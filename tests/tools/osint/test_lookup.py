import asyncio

import httpx
import pytest

from athena.tools.osint import lookup as lookup_module
from athena.tools.osint.lookup import (
    LookupResult,
    UsernameError,
    check_site,
    classify,
    lookup,
    validate_username,
)
from athena.tools.osint.sites import SHERLOCK, Site


def site(name="Example", host="example.com", **overrides):
    values = {
        "name": name,
        "category": "coding",
        "check_url": f"https://{host}/{{account}}",
        "profile_url": f"https://{host}/{{account}}",
        "exists_code": 200,
        "exists_string": "profile",
        "missing_code": 404,
        "missing_string": "missing",
    }
    return Site(**{**values, **overrides})


async def run_one(handler, target=None):
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        return await check_site(client, target or site(), "jane")


@pytest.mark.parametrize(
    ("code", "body", "expected"),
    [
        (200, "the profile page", "found"),
        (404, "account missing", "not_found"),
        (200, "nothing relevant", "unknown"),
        (404, "the profile page", "unknown"),
        (403, "blocked by firewall", "unknown"),
        (429, "too many requests", "unknown"),
        (503, "", "unknown"),
    ],
)
def test_classify(code, body, expected):
    assert classify(site(), code, body) == expected


def test_page_matching_both_patterns_is_unknown():
    both = site(exists_code=200, missing_code=200)
    assert classify(both, 200, "profile and missing") == "unknown"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("jane", "jane"), ("@jane", "jane"), ("  jane.doe_1-a ", "jane.doe_1-a")],
)
def test_valid_usernames(value, expected):
    assert validate_username(value) == expected


@pytest.mark.parametrize(
    "value", ["", "@", "a b", "../etc", "a/b", "a?b=c", "a#b", "a%2fb", "x" * 65, "ja\nne"]
)
def test_invalid_usernames(value):
    with pytest.raises(UsernameError):
        validate_username(value)


async def test_found_result_reports_the_profile_link():
    target = site(check_url="https://api.example.com/{account}")
    result = await run_one(lambda _r: httpx.Response(200, text="profile"), target)
    assert result.status == "found"
    assert result.url == "https://example.com/jane"


@pytest.mark.parametrize(
    "error", [httpx.ConnectError("no"), httpx.ReadTimeout("slow"), httpx.TooManyRedirects("loop")]
)
async def test_network_failures_are_unknown_and_never_not_found(error):
    def fail(_request):
        raise error

    result = await run_one(fail)
    assert result.status == "unknown"
    assert result.detail == type(error).__name__


async def test_redirect_is_not_followed():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(302, headers={"Location": "https://elsewhere.test/"})

    results = [r async for r in lookup("jane", [site()], transport=httpx.MockTransport(handler))]
    assert len(requests) == 1
    assert results[0].status == "unknown"


async def test_body_after_the_size_limit_is_ignored(monkeypatch):
    monkeypatch.setattr(lookup_module, "MAX_BODY_BYTES", 10)
    result = await run_one(lambda _r: httpx.Response(200, text="x" * 50 + "profile"))
    assert result.status == "unknown"


async def test_response_that_never_finishes_hits_the_deadline(monkeypatch):
    monkeypatch.setattr(lookup_module, "SITE_DEADLINE", 0.05)

    async def stall(_request):
        await asyncio.sleep(5)
        return httpx.Response(200, text="profile")

    result = await run_one(stall)
    assert result.status == "unknown"


async def test_each_site_is_requested_once_with_a_generic_identity():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(404, text="missing")

    sites = [site(f"S{i}", f"s{i}.test") for i in range(30)]
    results = [r async for r in lookup("jane", sites, transport=httpx.MockTransport(handler))]
    assert len(results) == 30
    assert sorted(str(r.url.host) for r in requests) == sorted(f"s{i}.test" for i in range(30))
    assert {r.headers["user-agent"] for r in requests} == {"athena-osint"}
    assert all("cookie" not in r.headers for r in requests)


async def test_concurrency_is_limited():
    active = peak = 0

    async def handler(_request):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.005)
        active -= 1
        return httpx.Response(404, text="missing")

    sites = [site(f"S{i}", f"s{i}.test") for i in range(60)]
    async for _ in lookup("jane", sites, transport=httpx.MockTransport(handler)):
        pass
    assert 1 < peak <= lookup_module.MAX_CONCURRENT


async def test_invalid_username_makes_no_requests():
    def handler(_request):
        raise AssertionError("no request should be made")

    with pytest.raises(UsernameError):
        async for _ in lookup("a/b", [site()], transport=httpx.MockTransport(handler)):
            pass


async def test_stopping_early_cancels_outstanding_requests():
    finished = []

    async def handler(request):
        if request.url.host != "s0.test":
            await asyncio.sleep(30)
        finished.append(request.url.host)
        return httpx.Response(404, text="missing")

    sites = [site(f"S{i}", f"s{i}.test") for i in range(10)]
    results = lookup("jane", sites, transport=httpx.MockTransport(handler))
    async for _ in results:
        break
    await asyncio.wait_for(results.aclose(), timeout=2)
    assert finished == ["s0.test"]


async def test_dataset_format_headers_are_sent_but_identity_stays_ours():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(404, text="missing")

    target = site(headers=(("Accept", "application/json"),))
    async for _ in lookup("jane", [target], transport=httpx.MockTransport(handler)):
        pass
    assert seen[0].headers["accept"] == "application/json"
    assert seen[0].headers["user-agent"] == "athena-osint"


def loose(rule, **overrides):
    return site(rule=rule, source=SHERLOCK, follow_redirects=rule != "redirect", **overrides)


@pytest.mark.parametrize(
    ("code", "body", "expected"),
    [
        (200, "a page", "found"),
        (404, "", "not_found"),
        (410, "", "not_found"),
        (403, "forbidden", "unknown"),
        (429, "slow down", "unknown"),
        (500, "", "unknown"),
        (200, "<title>Just a moment...</title>", "unknown"),
        (200, "please complete the CAPTCHA", "unknown"),
    ],
)
def test_status_rule_never_treats_a_block_as_an_answer(code, body, expected):
    assert classify(loose("status"), code, body) == expected


def test_status_rule_uses_the_sites_own_error_code():
    assert classify(loose("status", error_codes=(400,)), 400, "") == "not_found"


@pytest.mark.parametrize(
    ("code", "body", "expected"),
    [
        (200, "welcome", "found"),
        (200, "user does not exist here", "not_found"),
        (404, "user does not exist here", "not_found"),
        (403, "forbidden", "unknown"),
        (200, "", "unknown"),
        (200, "just a moment", "unknown"),
    ],
)
def test_message_rule(code, body, expected):
    target = loose("message", error_messages=("does not exist",))
    assert classify(target, code, body) == expected


@pytest.mark.parametrize(
    ("code", "expected"),
    [(200, "found"), (302, "not_found"), (404, "not_found"), (403, "unknown")],
)
def test_redirect_rule(code, expected):
    assert classify(loose("redirect"), code, "page") == expected


async def test_impossible_username_is_answered_without_a_request():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, text="page")

    target = loose("status", username_pattern="^[0-9]+$")
    results = [r async for r in lookup("jane", [target], transport=httpx.MockTransport(handler))]
    assert results[0].status == "not_found"
    assert requests == []


async def test_redirects_are_followed_for_rules_that_expect_them():
    def handler(request):
        if request.url.host == "a.test":
            return httpx.Response(302, headers={"Location": "https://b.test/final"})
        return httpx.Response(200, text="a page")

    target = loose("status", check_url="https://a.test/{account}")
    results = [r async for r in lookup("jane", [target], transport=httpx.MockTransport(handler))]
    assert results[0].status == "found"
    assert results[0].is_likely_only


@pytest.mark.parametrize(
    "location",
    ["https://www.instagram.com/jane/", "https://www.linkedin.com/in/jane", "https://x.com/jane"],
)
async def test_redirect_can_never_reach_a_strict_platform(location):
    hosts = []

    def handler(request):
        hosts.append(request.url.host)
        return httpx.Response(302, headers={"Location": location})

    target = loose("status", check_url="https://a.test/{account}")
    results = [r async for r in lookup("jane", [target], transport=httpx.MockTransport(handler))]
    assert hosts == ["a.test"]
    assert results[0].status == "unknown"


def test_only_sherlock_finds_count_as_likely():
    assert LookupResult("A", "c", "u", "found", source=SHERLOCK).is_likely_only
    assert not LookupResult("A", "c", "u", "found").is_likely_only
    assert not LookupResult("A", "c", "u", "not_found", source=SHERLOCK).is_likely_only
