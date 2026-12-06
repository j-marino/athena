import pytest

from athena.core.suggestion import COPY, OPEN_URL
from athena.tools.indicators.detect import refang, strip_tracking, suggest


def titles(text):
    return [item.title for item in suggest(text)]


def test_link_can_be_opened():
    result = suggest("see https://example.com/page.")[0]
    assert result.action == OPEN_URL
    assert result.payload == "https://example.com/page"


def test_tracking_parameters_are_offered_for_removal():
    results = suggest("https://a.test/p?id=1&utm_source=x&fbclid=y")
    clean = next(item for item in results if item.title == "Copy clean link")
    assert clean.payload == "https://a.test/p?id=1"


def test_clean_link_has_no_tracking_offer():
    assert "Copy clean link" not in titles("https://a.test/p?id=1")


@pytest.mark.parametrize(
    "url", ["https://a.test/p", "https://a.test/p?q=a+b&x=1", "https://a.test/#frag"]
)
def test_strip_tracking_leaves_clean_links_alone(url):
    assert strip_tracking(url) == url


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("hxxps://evil[.]example/a", "https://evil.example/a"),
        ("hXXp[://]evil(.)example", "http://evil.example"),
        ("evil[.]example[.]com", "evil.example.com"),
    ],
)
def test_refang(text, expected):
    assert refang(text) == expected


@pytest.mark.parametrize("text", ["hxxps://evil[.]example/a", "visit evil[.]example now"])
def test_defanged_links_can_be_copied_but_never_opened(text):
    results = suggest(text)
    assert results[0].title == "Copy refanged"
    assert results[0].action == COPY
    assert not any(item.action == OPEN_URL for item in results)


def test_cve_is_recognised_in_any_case_and_links_to_nvd():
    result = suggest("patched cve-2024-3094 today")[0]
    assert result.title == "Open CVE-2024-3094"
    assert result.payload == "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"


def test_public_ip_offers_whois_and_private_ip_does_not():
    assert titles("8.8.8.8") == ["Copy IP 8.8.8.8", "WHOIS 8.8.8.8"]
    assert titles("192.168.1.10") == ["Copy IP 192.168.1.10"]
    assert "private" in suggest("192.168.1.10")[0].preview


@pytest.mark.parametrize("text", ["999.1.1.1", "1.2.3", "1.2.3.4.5", "version 10.0.0.0.1"])
def test_not_quite_ips_are_ignored(text):
    assert not any("IP" in title for title in titles(text))


def test_ip_inside_a_link_is_not_reported_twice():
    assert not any("IP" in title for title in titles("http://8.8.8.8/path"))


def test_lone_domain_is_a_low_confidence_suggestion():
    result = suggest("example.com")[0]
    assert result.confidence == "low"
    assert result.payload == "https://www.whois.com/whois/example.com"


@pytest.mark.parametrize("text", ["main.py", "report.pdf", "see example.com today", "nodots"])
def test_files_and_domains_in_sentences_are_ignored(text):
    assert not any("WHOIS" in title for title in titles(text))


def test_number_of_results_is_limited():
    text = " ".join(f"https://a{i}.test/" for i in range(20))
    assert len(suggest(text)) == 3


def test_plain_text_gives_nothing():
    assert suggest("just some ordinary words") == []


def test_defanged_link_is_only_offered_once():
    assert titles("hxxps://evil[.]example/a") == ["Copy refanged"]


@pytest.mark.parametrize(
    "text",
    ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqYW5lIn0.sig", "someObject.getName", "App.myValue.field"],
)
def test_tokens_with_mixed_case_labels_are_not_domains(text):
    assert not any("WHOIS" in title for title in titles(text))


@pytest.mark.parametrize("text", ["example.com", "Example.com", "EXAMPLE.COM", "a-1.example.co"])
def test_normal_domain_casing_is_accepted(text):
    assert any("WHOIS" in title for title in titles(text))
