"""`athena recon here --outside`: the walk and its judging.

Nothing here reaches the network or reads the real machine. The judging gets made-up walks, and the
sending gets a fake `Net` that answers from a script. Sockets and name lookups are also made to
fail, so a test that slipped through to the real network fails loudly. Names are made up. The IPv6
answers are documentation addresses (RFC 3849). The IPv4 answers look public, since some tests judge
"public", and Python counts the RFC 5737 documentation ranges as not global.
"""

import email.utils
import json
import socket
import sys
import time

import httpx
import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import board, grants
from athena.core.registry import discover
from athena.domains.recon import here, outside
from athena.tools.recon import cli_here, outside_net

runner = CliRunner()
NO_SYS = None  # `here.assemble` only reads it for sensor files, which these tests don't use.
DATE = "Sat, 02 Jan 2027 10:00:00 GMT"
NOW = email.utils.parsedate_to_datetime(DATE).timestamp()
V4, V6 = "93.184.216.34", "2001:db8:0:1::5"
ISP_V4 = "151.101.1.69"  # A different public address: what a CDN may give another resolver.
HOSTILE_ORG = "Evil \x1b[2J\u202e Interceptor Ltd"


class NetworkUsed(AssertionError):
    pass


@pytest.fixture(autouse=True)
def no_network(monkeypatch, tmp_path):
    """Any real connection or name lookup fails the test, and grants and settings stay private."""

    def refuse(*args, **kwargs):
        raise NetworkUsed("a real connection or lookup")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))


def local(v6: bool = True, up: bool = True, v4_routes: list | None = None) -> dict:
    """What `here` reads: one physical link with a default route for each family."""
    v4_items = [
        {
            "family": 4,
            "kind": "default",
            "class": "default",
            "prefixlen": 0,
            "dev": "eth0",
            "device": "physical",
            "via": True,
            "proto": "dhcp",
            "gateway": "192.0.2.1",
        }
    ]
    v6_items = (
        [
            {
                "family": 6,
                "kind": "default",
                "class": "default",
                "prefixlen": 0,
                "dev": "eth0",
                "device": "physical",
                "via": True,
                "proto": "ra",
                "gateway": "",
            }
        ]
        if v6
        else []
    )
    return {
        "routes": {
            "v4": {"failure": "", "items": v4_items if v4_routes is None else v4_routes},
            "v6": {"failure": "", "items": v6_items},
        },
        "interfaces": {
            "failure": "",
            "items": [
                {
                    "name": "eth0",
                    "kind": "physical",
                    "how": "wired",
                    "up": up,
                    "v4": ["private"],
                    "v6": ["public"] if v6 else [],
                },
            ],
        },
        "gateway": {"failure": "", "ip": "192.0.2.1", "dev": "eth0", "seen": True, "shared": 0},
    }


def issuers(org: str = "Let's Encrypt") -> list[dict]:
    return [
        {"host": outside_net.judging.WALK_HOST, "status": "ok", "issuer": org},
        {"host": outside_net.judging.TLS_HOSTS[1], "status": "ok", "issuer": org},
    ]


def family(address: str, **over) -> dict:
    part = {
        "dns": {"status": "ok", "reason": "", "addresses": [address]},
        "tcp": {"status": "ok", "reason": ""},
        "http": {
            "status": "ok",
            "code": 200,
            "redirect": False,
            "expected": True,
            "date": DATE,
            "local": NOW,
        },
        "https": {"status": "ok", "reason": "", "hosts": issuers()},
        "doh": {"status": "ok", "addresses": [address]},
    }
    part.update(over)
    return part


def walk_ok(**over) -> dict:
    data = {
        "families": {"ipv4": family(V4, path={"status": "ok", "mtu": 1500}), "ipv6": family(V6)},
        "tamper": {
            "invalid": {"status": "none", "reason": "", "addresses": []},
            "random": {"status": "none", "reason": "", "addresses": []},
        },
        "clock": {"date": DATE, "local": NOW},
    }
    data.update(over)
    return data


def judged(local_data: dict | None = None, walk: dict | None = None):
    return outside.judge(
        local() if local_data is None else local_data, walk_ok() if walk is None else walk
    )


def rules(findings) -> list[str]:
    return [f.rule for f in findings]


def check_status(checks, part: str) -> str | None:
    found = next((c for c in checks if c.id == f"recon.here.outside.{part}"), None)
    return found.status if found else None


def text_of(findings) -> str:
    return json.dumps([f.to_dict() for f in findings], ensure_ascii=False)


# ---- Judging a clean walk, and the break


def test_a_clean_walk_reaches_https_and_says_no_tampering_was_seen_not_that_it_is_safe():
    findings, checks = judged()
    assert rules(findings).count("recon.here.outside.reached") == 2
    assert "recon.here.outside.break" not in rules(findings)
    none_seen = [f for f in findings if f.rule == "recon.here.outside.none_seen"]
    assert len(none_seen) == 1 and none_seen[0].severity == "info"
    assert "not a sign the network is safe" in none_seen[0].detail
    assert not [f for f in findings if f.severity in ("high", "medium", "low")]


def test_the_break_is_named_at_the_first_step_that_fails():
    walk = walk_ok()
    walk["families"]["ipv4"]["dns"] = {"status": "none", "reason": "", "addresses": []}
    findings, checks = judged(walk=walk)
    breaks = [f for f in findings if f.rule == "recon.here.outside.break"]
    assert [f.subject for f in breaks] == ["ipv4"]
    assert "name lookups (DNS)" in breaks[0].title
    assert check_status(checks, "ipv4.dns") == "failed"
    assert check_status(checks, "ipv6.dns") == "ran"


def test_a_link_that_is_down_breaks_at_the_link_and_nothing_more_is_claimed():
    findings, checks = judged(local_data=local(up=False))
    breaks = [f for f in findings if f.rule == "recon.here.outside.break"]
    assert {f.subject for f in breaks} == {"ipv4", "ipv6"}
    assert all("the link itself" in f.title for f in breaks)
    assert check_status(checks, "ipv4.link") == "failed"


def test_no_default_route_breaks_at_the_link_and_says_so():
    findings, checks = judged(local_data=local(v4_routes=[]))
    assert check_status(checks, "ipv4.link") == "failed"
    reason = next(c.reason for c in checks if c.id == "recon.here.outside.ipv4.link")
    assert "no default IPv4 route" in reason


def test_unreadable_routes_are_a_failed_check_never_a_clear_result():
    data = local()
    data["routes"]["v4"] = {"failure": "missing_program", "items": []}
    findings, checks = judged(local_data=data)
    assert check_status(checks, "ipv4.link") == "failed"
    assert "recon.here.outside.reached" not in [f.rule for f in findings if f.subject == "ipv4"]


def test_an_address_that_is_only_link_local_cannot_leave_the_link():
    data = local()
    data["interfaces"]["items"][0]["v4"] = ["link-local"]
    _findings, checks = judged(local_data=data)
    assert check_status(checks, "ipv4.address") == "failed"


def test_a_router_we_cannot_see_is_skipped_and_never_called_unreachable():
    data = local()
    data["gateway"] = {"failure": "", "ip": "192.0.2.1", "dev": "eth0", "seen": False, "shared": 0}
    _findings, checks = judged(local_data=data)
    assert check_status(checks, "ipv4.gateway") == "skipped"
    assert check_status(checks, "ipv6.gateway") == "skipped"


def test_a_certificate_that_does_not_verify_breaks_at_https():
    walk = walk_ok()
    walk["families"]["ipv4"]["https"] = {
        "status": "verify",
        "reason": "",
        "hosts": [
            {"host": outside_net.judging.WALK_HOST, "status": "verify", "reason": "bad chain"}
        ],
    }
    findings, checks = judged(walk=walk)
    assert check_status(checks, "ipv4.https") == "failed"
    assert any(f.rule == "recon.here.outside.break" and "HTTPS" in f.title for f in findings)
    # It's the plainest sign of someone in the middle, so it's never followed by "none seen".
    assert "recon.here.outside.unverified" in rules(findings)
    assert "recon.here.outside.none_seen" not in rules(findings)


# ---- Tampering: the captive portal first


def test_a_redirect_from_the_connectivity_check_is_a_possible_captive_portal():
    walk = walk_ok()
    walk["families"]["ipv4"]["http"] = {
        "status": "ok",
        "code": 302,
        "redirect": True,
        "expected": False,
        "date": DATE,
        "local": NOW,
    }
    findings, _checks = judged(walk=walk)
    captive = [f for f in findings if f.rule == "recon.here.outside.captive"]
    assert [f.subject for f in captive] == ["ipv4"]
    assert captive[0].severity == "medium" and captive[0].confidence == "possible"


def test_the_known_word_is_no_portal():
    findings, checks = judged()
    assert "recon.here.outside.captive" not in rules(findings)
    assert check_status(checks, "ipv4.captive") == "ran"


def test_a_login_page_with_a_200_is_a_possible_captive_portal():
    walk = walk_ok()
    walk["families"]["ipv6"]["http"]["expected"] = False
    findings, _checks = judged(walk=walk)
    assert "recon.here.outside.captive" in rules(findings)


def test_a_failed_plain_http_request_is_a_failed_check_not_a_clear_result():
    walk = walk_ok()
    walk["families"]["ipv4"]["http"] = {"status": "failed", "reason": "timed out"}
    findings, checks = judged(walk=walk)
    assert check_status(checks, "ipv4.captive") == "failed"
    assert "recon.here.outside.captive" not in rules(findings)


def test_the_real_sender_works_over_both_families(monkeypatch):
    """Only the wire is fake here: a fake `Net` can't catch a mistake in the real one."""
    bound = []

    def answer(request):
        if request.url.host == outside.DOH_HOST:
            return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 1, "data": V4}]})
        return httpx.Response(200, text="success\n", headers={"Date": DATE})

    def transport(local_address, **_rest):
        bound.append(local_address)
        return httpx.MockTransport(answer)

    monkeypatch.setattr(httpx, "HTTPTransport", transport)
    net = outside_net.Net()
    for version in (4, 6):
        got = net.http(outside_net.FAMILY[version], outside.CAPTIVE_URL, 1.0, lambda: NOW)
        assert got["code"] == 200 and got["expected"] is True and got["date"] == DATE
    doh = net.doh(outside_net.FAMILY[4], outside.WALK_HOST, "A", 1.0)
    assert doh == {"status": "ok", "addresses": [V4]}
    assert bound == ["0.0.0.0", "::", "0.0.0.0"]


# ---- Tampering: DNS


def test_a_resolver_that_invents_an_answer_for_an_invalid_name_is_a_likely_finding():
    walk = walk_ok()
    walk["tamper"]["invalid"] = {"status": "ok", "reason": "", "addresses": ["192.0.2.80"]}
    findings, _checks = judged(walk=walk)
    invented = [f for f in findings if f.rule == "recon.here.outside.dns_invented"]
    assert len(invented) == 1 and invented[0].confidence == "likely"


def test_a_random_name_that_resolves_is_the_same_kind_of_finding():
    walk = walk_ok()
    walk["tamper"]["random"] = {"status": "ok", "reason": "", "addresses": [V6]}
    findings, _checks = judged(walk=walk)
    assert "recon.here.outside.dns_invented" in rules(findings)


def test_different_public_answers_are_normal_for_a_cdn_and_not_called_tampering():
    walk = walk_ok()
    walk["families"]["ipv4"]["dns"] = {"status": "ok", "reason": "", "addresses": [V4]}
    walk["families"]["ipv4"]["doh"] = {"status": "ok", "addresses": [ISP_V4]}
    findings, checks = judged(walk=walk)
    assert "recon.here.outside.dns_compare" not in rules(findings)
    assert check_status(checks, "ipv4.dns_compare") == "ran"


def test_a_name_the_resolver_says_is_missing_but_a_public_resolver_has_is_a_possible_finding():
    walk = walk_ok()
    walk["families"]["ipv4"]["dns"] = {"status": "none", "reason": "", "addresses": []}
    findings, _checks = judged(walk=walk)
    compare = [f for f in findings if f.rule == "recon.here.outside.dns_compare"]
    assert compare and compare[0].confidence == "possible"


def test_a_public_name_answered_only_with_addresses_inside_the_network_is_a_likely_finding():
    walk = walk_ok()
    walk["families"]["ipv4"]["dns"] = {"status": "ok", "reason": "", "addresses": ["192.168.7.7"]}
    findings, _checks = judged(walk=walk)
    compare = [f for f in findings if f.rule == "recon.here.outside.dns_compare"]
    assert compare and compare[0].confidence == "likely"


def test_an_unreadable_fixed_resolver_answer_is_a_failed_check_and_nothing_is_compared():
    walk = walk_ok()
    walk["families"]["ipv4"]["doh"] = {"status": "failed", "reason": "HTTP 503"}
    findings, checks = judged(walk=walk)
    assert check_status(checks, "ipv4.dns_compare") == "failed"
    assert "recon.here.outside.dns_compare" not in rules(findings)


# ---- Tampering: certificates, clock, path size


def test_a_certificate_from_a_private_authority_is_a_possible_finding_with_hostile_text_cleaned():
    walk = walk_ok()
    walk["families"]["ipv4"]["https"]["hosts"] = issuers(HOSTILE_ORG)
    findings, _checks = judged(walk=walk)
    issuer = [f for f in findings if f.rule == "recon.here.outside.issuer"]
    assert issuer and issuer[0].confidence == "possible"
    assert "\x1b" not in text_of(issuer) and "\u202e" not in text_of(issuer)


def test_a_public_authority_is_not_a_finding():
    walk = walk_ok()
    walk["families"]["ipv4"]["https"]["hosts"] = issuers("DigiCert Inc")
    findings, checks = judged(walk=walk)
    assert "recon.here.outside.issuer" not in rules(findings)
    assert check_status(checks, "tamper.issuer") == "ran"


def test_a_clock_far_from_the_date_header_is_a_low_possible_finding():
    walk = walk_ok(clock={"date": DATE, "local": NOW + 900})
    findings, _checks = judged(walk=walk)
    clock = [f for f in findings if f.rule == "recon.here.outside.clock"]
    assert clock and clock[0].severity == "low" and "ahead" in clock[0].detail


def test_a_clock_within_five_minutes_is_not_a_finding():
    walk = walk_ok(clock={"date": DATE, "local": NOW + 200})
    findings, checks = judged(walk=walk)
    assert "recon.here.outside.clock" not in rules(findings)
    assert check_status(checks, "tamper.clock") == "ran"


def test_an_unreadable_date_header_is_a_failed_check():
    walk = walk_ok(clock={"date": "not a date", "local": NOW})
    _findings, checks = judged(walk=walk)
    assert check_status(checks, "tamper.clock") == "failed"


@pytest.mark.parametrize(
    "path, status, found",
    [
        ({"status": "ok", "mtu": 1492}, "ran", True),
        ({"status": "ok", "mtu": 1500}, "ran", False),
        ({"status": "silent"}, "skipped", False),
        ({"status": "failed", "reason": "Network is down"}, "failed", False),
    ],
)
def test_path_size_is_only_told_from_what_a_router_said(path, status, found):
    walk = walk_ok()
    walk["families"]["ipv4"]["path"] = path
    findings, checks = judged(walk=walk)
    assert check_status(checks, "ipv4.path") == status
    assert ("recon.here.outside.path" in rules(findings)) is found


def test_path_size_over_ipv6_is_unsupported_and_says_why():
    _findings, checks = judged()
    unsupported = next(c for c in checks if c.id == "recon.here.outside.ipv6.path")
    assert unsupported.status == "unsupported" and "1280" in unsupported.reason


# ---- Can't tell, and bad data


def test_with_no_walk_at_all_every_tampering_check_says_it_did_not_run():
    findings, checks = judged(walk={})
    assert "recon.here.outside.none_seen" not in rules(findings)
    assert check_status(checks, "tamper") == "skipped"
    assert all(c.status != "ran" for c in checks if c.id.startswith("recon.here.outside.tamper"))


@pytest.mark.parametrize(
    "walk",
    [
        "garbage",
        None,
        [],
        {"families": "x", "tamper": [], "clock": 5},
        {"families": {"ipv4": None, "ipv6": 3}, "tamper": {"invalid": "x"}, "clock": None},
        {"families": {"ipv4": {"dns": {"status": "ok", "addresses": "nope"}}}},
    ],
)
def test_malformed_walk_data_never_crashes_and_never_reads_as_fine(walk):
    findings, checks = outside.judge(local(), walk)
    assert isinstance(findings, list) and isinstance(checks, list)
    assert "recon.here.outside.none_seen" not in rules(findings)


def test_hostile_addresses_from_the_walk_are_dropped_not_shown():
    walk = walk_ok()
    walk["families"]["ipv4"]["dns"] = {
        "status": "ok",
        "reason": "",
        "addresses": ["\x1b[31m", "::1", V4],
    }
    findings, checks = judged(walk=walk)
    assert "\x1b" not in text_of(findings)
    assert check_status(checks, "ipv4.dns") == "ran"


def test_the_announcement_names_every_host_and_says_nothing_is_kept():
    text = outside.announce()
    assert all(host in text for host in outside.HOSTS)
    assert "nothing is kept" in text and "nothing about this machine" in text.lower()


def test_the_fixed_host_list_is_the_only_list_and_has_no_address_in_it():
    assert set(outside.HOSTS) == {
        "detectportal.firefox.com",
        "www.kernel.org",
        "www.debian.org",
        "cloudflare-dns.com",
        "1.1.1.1",
    }
    assert outside.CAPTIVE_URL == "http://detectportal.firefox.com/success.txt"


# ---- The sending, through a fake Net


class FakeNet(outside_net.Net):
    """Answers each send from a script, and records what was asked, and of which host."""

    def __init__(self, script: dict | None = None):
        self.script = script or {}
        self.asked: list[tuple[str, str]] = []  # (kind, host name), as the walk named it

    def resolve(self, host, family, seconds):
        self.asked.append(("dns", host))
        return self.script.get("resolve", ("ok", "", [(V4, (V4, 443))]))

    def connect(self, sockaddr, family, seconds):
        return object()

    def tls(self, sock, host, seconds):
        self.asked.append(("tls", host))
        return {"status": "ok", "issuer": "Let's Encrypt"}

    def http(self, family, url, seconds, clock):
        self.asked.append(("http", httpx.URL(url).host))
        return {
            "status": "ok",
            "code": 200,
            "redirect": False,
            "expected": True,
            "date": DATE,
            "local": NOW,
        }

    def doh(self, family, name, rrtype, seconds):
        self.asked.append(("doh", outside.DOH_HOST))
        return {"status": "ok", "addresses": [V4]}

    def path(self, seconds):
        self.asked.append(("udp", outside.RESOLVER_V4))
        return {"status": "ok", "mtu": 1500}


def test_the_walk_uses_only_listed_hosts_and_keeps_to_the_time_limit():
    net = FakeNet()
    result = outside_net.walk(local(), net=net, clock=lambda: NOW)
    named = {host for _kind, host in net.asked if not host.startswith("athena-")}
    assert named <= set(outside.HOSTS)
    made_up = [host for _kind, host in net.asked if host.startswith("athena-")]
    assert len(made_up) == 2  # The two names that can't exist, each asked once.
    assert result["families"]["ipv4"]["https"]["hosts"][0]["status"] == "ok"
    assert len(result["families"]["ipv4"]["https"]["hosts"]) == 2
    assert result["clock"] == {"date": DATE, "local": NOW}
    assert result["families"]["ipv4"]["path"] == {"status": "ok", "mtu": 1500}


def test_the_walk_asks_for_two_random_names_that_cannot_exist():
    net = FakeNet(script={"resolve": ("none", "", [])})
    result = outside_net.walk(local(), net=net, clock=lambda: NOW)
    names = [host for kind, host in net.asked if kind == "dns" and host.startswith("athena-")]
    assert len(names) == 2
    assert names[0].endswith(".invalid") and names[1].endswith(".example.com")
    assert result["tamper"]["invalid"]["status"] == "none"


def test_out_of_time_from_the_start_sends_nothing_and_says_so(monkeypatch):
    monkeypatch.setattr(outside, "DEADLINE", 0)
    net = FakeNet()
    result = outside_net.walk(local(), net=net, clock=lambda: NOW)
    assert net.asked == []
    assert result["families"]["ipv4"]["dns"]["status"] == "skipped"
    assert "Out of time" in result["families"]["ipv4"]["dns"]["reason"]


def test_a_family_with_no_default_route_is_not_tried_at_all():
    net = FakeNet()
    result = outside_net.walk(local(v6=False), net=net, clock=lambda: NOW)
    assert result["families"]["ipv6"] == {}
    assert not any(host == V6 for _kind, host in net.asked)


def test_the_made_up_names_may_be_looked_up_and_nothing_else_unlisted_may(monkeypatch):
    """The two names that can't exist may be looked up. Nothing else unlisted may be."""
    asked = []

    def missing(name, *args, **kwargs):
        asked.append(name)
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", missing)
    invalid = outside_net.made_up_name("invalid")
    random = outside_net.made_up_name("example.com")
    assert outside_net.Net().resolve(invalid, socket.AF_UNSPEC, 1.0)[0] == "none"
    assert outside_net.Net().resolve(random, socket.AF_UNSPEC, 1.0)[0] == "none"
    assert asked == [invalid, random]
    with pytest.raises(outside_net.Refused):
        outside_net.Net().resolve("example.org", socket.AF_UNSPEC, 1.0)
    with pytest.raises(outside_net.Refused):
        outside_net.Net().resolve("athena-abc.example.org", socket.AF_UNSPEC, 1.0)
    assert asked == [invalid, random]


def test_the_request_guard_refuses_a_host_that_is_not_on_the_list():
    with pytest.raises(outside_net.Refused):
        outside_net.check("example.org")
    with pytest.raises(outside_net.Refused):
        outside_net.Net().http(4, "http://example.org/", 1.0, time.time)
    assert not any(h == "example.org" for _k, h in FakeNet().asked)


def test_the_query_is_exactly_the_size_asked_and_carries_a_padding_option():
    small = outside_net._query("www.kernel.org", 512, 0x1234)
    large = outside_net._query("www.kernel.org", 1472, 0x1234)
    assert len(small) == 512 and len(large) == 1472
    assert large[:2] == b"\x12\x34"
    assert b"\x00\x0c" in large  # The RFC 7830 padding option code, 12.


def test_a_doh_answer_gives_only_checked_addresses_of_the_right_kind():
    body = json.dumps(
        {
            "Status": 0,
            "Answer": [
                {"type": 1, "data": V4},
                {"type": 1, "data": "not-an-address"},
                {"type": 28, "data": V6},
                {"type": 1, "data": "\x1b[31m"},
            ],
        }
    ).encode()
    found = outside_net._doh_answer(body, "A")
    assert found == {"status": "ok", "addresses": [V4]}


@pytest.mark.parametrize(
    "body, status",
    [
        (b"{not json", "failed"),
        (b"[]", "failed"),
        (json.dumps({"Status": 3}).encode(), "none"),
        (json.dumps({"Status": 0, "Answer": [{"type": 28, "data": V6}]}).encode(), "none"),
    ],
)
def test_odd_doh_answers_are_failed_or_none_never_ok(body, status):
    assert outside_net._doh_answer(body, "A")["status"] == status


def test_the_certificate_issuer_is_its_organisation_or_nothing():
    cert = {"issuer": ((("countryName", "US"),), (("organizationName", "Let's Encrypt"),))}
    assert outside_net._issuer(cert) == "Let's Encrypt"
    assert outside_net._issuer({}) == ""
    assert outside_net._issuer("garbage") == ""


def test_a_name_that_does_not_exist_is_none_and_a_failed_lookup_is_failed(monkeypatch):
    def missing(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", missing)
    assert outside_net.Net().resolve("www.kernel.org", socket.AF_INET, 1.0)[0] == "none"

    def broken(*args, **kwargs):
        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure")

    monkeypatch.setattr(socket, "getaddrinfo", broken)
    assert outside_net.Net().resolve("www.kernel.org", socket.AF_INET, 1.0)[0] == "failed"


# ---- The command line


@pytest.fixture
def fake_here(monkeypatch):
    """`here` reads the real machine, so tests give it reads that all fail. The walk is separate."""

    def collect(run=None, sys_root=None, outside_walk=None):
        data = here.assemble(_empty_outputs(), NO_SYS)
        if outside_walk is not None:
            data["outside"] = outside_walk(data)
        return data

    monkeypatch.setattr(here, "collect", collect)


def _empty_outputs() -> dict:
    """Outputs that make `assemble` read nothing at all, so no probe runs."""
    bad = {"stdout": "", "failure": "missing_program"}
    return {name: dict(bad) for name in here.COMMANDS}


def test_here_without_the_option_sends_nothing_and_never_loads_the_network_code(
    fake_here, monkeypatch
):
    # With the network module made unimportable, any import of it would fail this run.
    monkeypatch.setitem(sys.modules, "athena.tools.recon.outside_net", None)
    monkeypatch.setattr(socket.socket, "connect", lambda *a, **k: pytest.fail("sent"))
    result = runner.invoke(build_app(discover()), ["recon", "here", "--json", "--stable"])
    assert result.exit_code == 0, result.output
    assert "recon.here.outside" not in result.output


def test_outside_with_no_terminal_and_no_grant_is_refused_and_sends_nothing(fake_here, monkeypatch):
    monkeypatch.setattr(outside_net, "walk", lambda *a, **k: pytest.fail("walked"))
    result = runner.invoke(build_app(discover()), ["recon", "here", "--outside", "--json"])
    assert result.exit_code != 0
    assert "Not contacted" in result.output


def test_outside_for_an_agent_spends_its_grant_and_then_walks(fake_here, monkeypatch):
    monkeypatch.setattr(board, "known_agent", lambda: "agent-x")
    grants.give("outside", "", 1, 5)
    monkeypatch.setattr(outside_net, "walk", lambda data, **k: {"families": {}, "tamper": {}})
    result = runner.invoke(build_app(discover()), ["recon", "here", "--outside", "--json"])
    assert result.exit_code == 0, result.output
    assert grants.active() == {}
    again = runner.invoke(build_app(discover()), ["recon", "here", "--outside", "--json"])
    assert again.exit_code != 0 and "Not contacted" in again.output


def test_outside_for_a_person_at_a_terminal_needs_no_grant_and_names_the_hosts(
    fake_here, monkeypatch
):
    class Terminal:
        def isatty(self):
            return True

    monkeypatch.setattr(board, "known_agent", lambda: "")
    monkeypatch.setattr(cli_here, "sys", type("S", (), {"stdin": Terminal()}))
    walked = []
    monkeypatch.setattr(outside_net, "walk", lambda data, **k: walked.append(1) or {"families": {}})
    result = runner.invoke(build_app(discover()), ["recon", "here", "--outside", "--json"])
    assert result.exit_code == 0, result.output
    assert walked == [1]
    assert all(host in result.output for host in outside.HOSTS)


def test_outside_cannot_be_saved_or_loaded_from_a_snapshot(fake_here, tmp_path, monkeypatch):
    monkeypatch.setattr(outside_net, "walk", lambda *a, **k: pytest.fail("walked"))
    saved = tmp_path / "here.json"
    result = runner.invoke(
        build_app(discover()),
        ["recon", "here", "--outside", "--json", "--save-snapshot", str(saved)],
    )
    assert result.exit_code != 0 and not saved.exists()
    loaded = runner.invoke(
        build_app(discover()),
        ["recon", "here", "--outside", "--json", "--from-snapshot", str(saved)],
    )
    assert loaded.exit_code != 0


def test_the_help_names_the_option_and_says_here_sends_nothing_without_it():
    result = runner.invoke(build_app(discover()), ["recon", "here", "--help"])
    assert "--outside" in result.output and "Sends nothing" in result.output
