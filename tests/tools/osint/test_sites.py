import json

import httpx
import pytest

from athena.tools.osint import sites as sites_module
from athena.tools.osint.sites import (
    MANUAL_ONLY,
    SHERLOCK,
    SHERLOCK_FALSE_POSITIVES,
    Site,
    SitesError,
    load_sites,
    parse_catalog,
    parse_sherlock,
    sherlock_cache_path,
    update_sites,
)
from athena.tools.osint.sites import update_sherlock as REAL_UPDATE_SHERLOCK


def entry(name="Example", cat="coding", uri="https://example.com/{account}", **extra):
    return {
        "name": name,
        "cat": cat,
        "uri_check": uri,
        "e_code": 200,
        "e_string": "profile",
        "m_code": 404,
        "m_string": "missing",
        "known": ["someone"],
        **extra,
    }


def catalog(*entries):
    return parse_catalog({"sites": list(entries)})


def checkable_names(*entries):
    return [site.name for site in catalog(*entries).checkable]


def manual_names(*entries):
    return [site.name for site in catalog(*entries).manual if site.name not in MANUAL_ONLY]


def test_ordinary_site_is_checkable():
    assert checkable_names(entry()) == ["Example"]


@pytest.mark.parametrize(
    "host",
    [
        "www.instagram.com",
        "instagram.com",
        "www.facebook.com",
        "www.linkedin.com",
        "www.tiktok.com",
        "x.com",
        "twitter.com",
        "www.threads.com",
        "www.snapchat.com",
    ],
)
def test_strict_platforms_are_never_checkable(host):
    assert checkable_names(entry(uri=f"https://{host}/{{account}}")) == []


@pytest.mark.parametrize(
    ("name", "uri"),
    [
        ("Instagram (Imginn)", "https://imginn.com/{account}/"),
        ("Instagram_archives", "https://archive.org/wayback/available?url=instagram.com/{account}"),
        ("Twitter archived profile", "https://archive.org/wayback?url=twitter.com/{account}"),
    ],
)
def test_mirrors_of_strict_platforms_are_never_checkable(name, uri):
    assert checkable_names(entry(name=name, uri=uri)) == []
    assert manual_names(entry(name=name, uri=uri)) == []


def test_lookalike_domain_is_not_treated_as_strict():
    assert checkable_names(entry(uri="https://netflix.com/{account}")) == ["Example"]


def test_every_strict_platform_has_a_manual_link():
    manual = {site.name: site for site in catalog(entry()).manual}
    assert set(MANUAL_ONLY) <= set(manual)
    assert manual["LinkedIn"].url_for("jane") == "https://www.linkedin.com/in/jane"


@pytest.mark.parametrize("category", ["xx NSFW xx", "dating", "Health", "political"])
def test_sensitive_categories_are_left_out_entirely(category):
    assert checkable_names(entry(cat=category)) == []
    assert manual_names(entry(cat=category, protection=["other"])) == []


@pytest.mark.parametrize(
    "extra",
    [
        {"post_body": "a=b"},
        {"headers": {"X-Token": "y"}},
        {"headers": {"Cookie": "a=b"}},
        {"headers": {"Origin": "https://a.test", "User-Agent": "x"}},
        {"headers": "nonsense"},
        {"valid": False},
    ],
)
def test_sites_needing_special_requests_are_left_out(extra):
    assert checkable_names(entry(**extra)) == []


def test_harmless_headers_keep_a_site_but_only_format_headers_are_sent():
    site = catalog(
        entry(headers={"User-Agent": "Mozilla/5.0 fake", "Accept": "application/json"})
    ).checkable[0]
    assert site.headers == (("Accept", "application/json"),)


def test_protected_site_becomes_a_manual_link():
    assert checkable_names(entry(protection=["cloudflare"])) == []
    assert manual_names(entry(protection=["cloudflare"])) == ["Example"]


def test_protected_site_with_no_usable_link_is_dropped():
    protected = entry(protection=["other"], uri="https://example.com/api/{account}")
    protected["uri_pretty"] = "https://example.com/"
    assert manual_names(protected) == []


@pytest.mark.parametrize(
    "bad",
    [
        "not a dict",
        entry(uri="ftp://example.com/{account}"),
        entry(uri="javascript:alert('{account}')"),
        entry(uri="https://example.com/no-placeholder"),
        entry(e_string=""),
        entry(e_code="200"),
        {"name": "Incomplete"},
    ],
)
def test_malformed_entries_are_skipped_without_losing_good_ones(bad):
    assert checkable_names(bad, entry()) == ["Example"]


def test_names_from_dataset_are_sanitized():
    assert checkable_names(entry(name="Evil\x1b[2Jsite"))[0].startswith("Evil")
    assert "\x1b" not in checkable_names(entry(name="Evil\x1b[2Jsite"))[0]


@pytest.mark.parametrize("dataset", [{}, {"sites": []}, {"sites": "x"}, []])
def test_unusable_dataset_is_an_error(dataset):
    with pytest.raises(SitesError):
        parse_catalog(dataset)


def test_urls_strip_bad_characters_and_prefer_the_profile_link():
    site = catalog(
        entry(
            uri="https://api.example.com/{account}",
            uri_pretty="https://example.com/u/{account}",
            strip_bad_char=".",
        )
    ).checkable[0]
    assert site.url_to_check("j.doe") == "https://api.example.com/jdoe"
    assert site.url_to_show("j.doe") == "https://example.com/u/jdoe"


def test_category_filter_is_case_insensitive():
    both = catalog(entry(name="A", cat="Coding"), entry(name="B", cat="gaming"))
    assert [site.name for site in both.in_category("coding").checkable] == ["A"]


def test_site_is_immutable():
    assert isinstance(catalog(entry()).checkable[0], Site)


def serving(body, status=200):
    return httpx.MockTransport(lambda _request: httpx.Response(status, content=body))


def test_update_writes_a_valid_list(tmp_path):
    path = tmp_path / "nested" / "sites.json"
    data = json.dumps({"sites": [entry()]}).encode()
    assert update_sites(path, transport=serving(data)) == 1
    assert [site.name for site in load_sites(path).checkable] == ["Example"]


@pytest.mark.parametrize(
    "transport",
    [
        serving(b"not json"),
        serving(b'{"sites": []}'),
        serving(b"oops", status=500),
    ],
)
def test_bad_download_keeps_the_working_list(tmp_path, transport):
    path = tmp_path / "sites.json"
    path.write_text(json.dumps({"sites": [entry()]}))
    with pytest.raises(SitesError):
        update_sites(path, transport=transport)
    assert [site.name for site in load_sites(path).checkable] == ["Example"]
    assert [p.name for p in tmp_path.iterdir()] == ["sites.json"]


def test_oversized_download_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(sites_module, "MAX_DATASET_BYTES", 10)
    with pytest.raises(SitesError):
        update_sites(tmp_path / "s.json", transport=serving(b"x" * 100))
    assert not (tmp_path / "s.json").exists()


def test_corrupt_cache_explains_how_to_fix_it(tmp_path):
    path = tmp_path / "sites.json"
    path.write_text("not json")
    with pytest.raises(SitesError, match="update-sites"):
        load_sites(path)


def test_first_use_downloads_the_list(tmp_path, monkeypatch):
    path = tmp_path / "sites.json"

    def fake_update(target):
        target.write_text(json.dumps({"sites": [entry()]}))

    monkeypatch.setattr(sites_module, "update_sites", fake_update)
    assert load_sites(path).checkable


def test_cache_follows_xdg_setting(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert sites_module.default_cache_path() == tmp_path / "athena" / "wmn-data.json"


def sherlock_entry(**overrides):
    return {"url": "https://loose.test/{}", "errorType": "status_code", **overrides}


def sherlock_sites(data, wmn=None):
    return parse_sherlock(data, {"sites": wmn or []})


def test_sherlock_site_is_converted_and_labelled():
    site = sherlock_sites({"Loose": sherlock_entry()})[0]
    assert site.name == "Loose"
    assert site.source == SHERLOCK
    assert site.rule == "status"
    assert site.follow_redirects is True
    assert site.url_to_check("jane") == "https://loose.test/jane"


def test_sherlock_rules_are_mapped():
    message = sherlock_sites({"M": sherlock_entry(errorType="message", errorMsg=["gone", "x"])})[0]
    assert message.rule == "message"
    assert message.error_messages == ("gone", "x")
    redirect = sherlock_sites({"R": sherlock_entry(errorType="response_url")})[0]
    assert redirect.rule == "redirect"
    assert redirect.follow_redirects is False
    code = sherlock_sites({"C": sherlock_entry(errorCode=[404, 410])})[0]
    assert code.error_codes == (404, 410)


def test_probe_url_is_checked_but_profile_url_is_shown():
    site = sherlock_sites(
        {"P": sherlock_entry(url="https://a.test/{}", urlProbe="https://api.a.test/u/{}")}
    )[0]
    assert site.url_to_check("j") == "https://api.a.test/u/j"
    assert site.url_to_show("j") == "https://a.test/j"


@pytest.mark.parametrize(
    "bad",
    [
        sherlock_entry(isNSFW=True),
        sherlock_entry(headers={"X": "y"}),
        sherlock_entry(request_method="POST"),
        sherlock_entry(request_method="HEAD"),
        sherlock_entry(errorType="message"),
        sherlock_entry(errorType="something new"),
        sherlock_entry(url="ftp://a.test/{}"),
        sherlock_entry(url="https://a.test/no-placeholder"),
        sherlock_entry(url=5),
        sherlock_entry(regexCheck="(unclosed"),
        sherlock_entry(regexCheck=5),
        sherlock_entry(urlProbe=5),
        "not a dict",
    ],
)
def test_unusable_sherlock_entries_are_skipped_without_losing_good_ones(bad):
    assert [s.name for s in sherlock_sites({"Bad": bad, "Good": sherlock_entry()})] == ["Good"]


@pytest.mark.parametrize(
    "name",
    [
        "RoyalCams",
        "Gesundheitsfrage",
        "znanylekarz.pl",
        "Archive of Our Own",
        "1337x",
        "Cracked Forum",
    ],
)
def test_sensitive_and_risky_sherlock_sites_are_left_out(name):
    assert sherlock_sites({name: sherlock_entry()}) == []


@pytest.mark.parametrize(
    "url",
    [
        "https://www.instagram.com/{}",
        "https://x.com/{}",
        "https://www.linkedin.com/in/{}",
        "https://m.facebook.com/{}",
    ],
)
def test_strict_platforms_never_come_back_through_sherlock(url):
    assert sherlock_sites({"Friendly name": sherlock_entry(url=url)}) == []


def test_probe_on_a_strict_platform_is_refused():
    data = {
        "Sneaky": sherlock_entry(url="https://a.test/{}", urlProbe="https://www.tiktok.com/@{}")
    }
    assert sherlock_sites(data) == []


def test_name_mentioning_a_strict_platform_is_refused():
    assert sherlock_sites({"Twitter": sherlock_entry()}) == []


def test_whatsmyname_rule_wins_for_a_shared_domain():
    wmn = [entry(uri="https://www.loose.test/u/{account}")]
    assert sherlock_sites({"Loose": sherlock_entry()}, wmn) == []


def test_site_excluded_as_sensitive_cannot_return_through_sherlock():
    wmn = [entry(name="Secret", cat="dating", uri="https://loose.test/{account}")]
    assert sherlock_sites({"Friendly": sherlock_entry()}, wmn) == []


def test_load_merges_both_sources(tmp_path):
    path = tmp_path / "wmn.json"
    path.write_text(json.dumps({"sites": [entry()]}))
    sherlock_cache_path(path).write_text(json.dumps({"Loose": sherlock_entry()}))
    catalog = load_sites(path)
    assert [site.name for site in catalog.checkable] == ["Example", "Loose"]
    assert catalog.warning is None
    assert [site.name for site in catalog.without_sherlock().checkable] == ["Example"]


def test_failed_sherlock_download_still_allows_a_lookup_and_warns(tmp_path):
    path = tmp_path / "wmn.json"
    path.write_text(json.dumps({"sites": [entry()]}))
    catalog = load_sites(path)
    assert [site.name for site in catalog.checkable] == ["Example"]
    assert "without Sherlock" in catalog.warning


def test_corrupt_sherlock_cache_still_allows_a_lookup_and_warns(tmp_path):
    path = tmp_path / "wmn.json"
    path.write_text(json.dumps({"sites": [entry()]}))
    sherlock_cache_path(path).write_text("not json")
    catalog = load_sites(path)
    assert [site.name for site in catalog.checkable] == ["Example"]
    assert catalog.warning


def test_real_sherlock_download_writes_the_file(tmp_path):
    target = tmp_path / "sherlock.json"
    REAL_UPDATE_SHERLOCK(target, transport=serving(b'{"A": {}}'))
    assert json.loads(target.read_text()) == {"A": {}}


@pytest.mark.parametrize("body", [b"not json", b"[1]"])
def test_bad_sherlock_download_keeps_the_old_file(tmp_path, body):
    target = tmp_path / "sherlock.json"
    target.write_text("{}")
    with pytest.raises(SitesError):
        REAL_UPDATE_SHERLOCK(target, transport=serving(body))
    assert target.read_text() == "{}"


@pytest.mark.parametrize("name", sorted(SHERLOCK_FALSE_POSITIVES))
def test_sherlock_false_positives_are_never_checked(name):
    assert sherlock_sites({name.title(): sherlock_entry()}) == []


def test_whatsmyname_false_positive_is_never_checked():
    assert checkable_names(entry(name="Mastodon API")) == []


def test_a_false_positive_in_one_source_keeps_the_other_sources_check():
    assert checkable_names(entry(name="GeeksForGeeks")) == ["GeeksForGeeks"]
