from urllib.parse import parse_qs, urlsplit

import pytest

from athena.tools.osint.settings import DEFAULT_SEARCH_URL
from athena.tools.osint.sites import ManualSite, Site, SiteCatalog
from athena.tools.osint.smart import (
    Clue,
    build_searches,
    clue_matches,
    matching_site_names,
    parse_clues,
)


def site(name, category="misc"):
    return Site(
        name, category, "https://a.test/{account}", "https://a.test/{account}", 200, "a", 404, "b"
    )


def terms(text):
    return [(clue.term, clue.kind) for clue in parse_clues(text)]


def test_the_example_from_the_brief():
    assert terms("works at microsoft, has a binance account") == [
        ("microsoft", "work"),
        ("binance", "account"),
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("works for Acme Corp", [("Acme Corp", "work")]),
        ("employed by NASA", [("NASA", "work")]),
        ("she works at Google", [("Google", "work")]),
        ("uses steam", [("steam", "account")]),
        ("has an xbox profile", [("xbox", "account")]),
        ("github account", [("github", "account")]),
        ("plays chess", [("plays chess", "other")]),
        ("microsoft and binance", [("microsoft", "other"), ("binance", "other")]),
        ("a; b\nc", [("a", "other"), ("b", "other"), ("c", "other")]),
    ],
)
def test_parsing(text, expected):
    assert terms(text) == expected


def test_empty_and_repeated_clues():
    assert parse_clues("") == []
    assert parse_clues(" , ,, ") == []
    assert len(parse_clues("Steam, steam, has a steam account")) == 1


def test_clue_text_is_sanitized():
    assert "\x1b" not in parse_clues("works at evil\x1b[2Jcorp")[0].term


def test_number_of_clues_is_limited():
    assert len(parse_clues(",".join(f"clue{i}" for i in range(50)))) == 8


def test_sites_match_on_whole_words_only():
    clues = [Clue("x", "x", "account")]
    assert matching_site_names(clues, ["X", "Xbox Gamertag", "Roblox"]) == {"X"}
    clues = [Clue("steam", "steam", "account")]
    assert matching_site_names(clues, ["Steam", "Steam Workshop", "Steampunk"]) == {
        "Steam",
        "Steam Workshop",
    }


def test_clue_can_match_a_category_or_a_manual_site():
    catalog = SiteCatalog(
        [site("PayPal.Me", "finance"), site("Roblox", "gaming")],
        [ManualSite("LinkedIn", "social", "https://l.test/{account}")],
    )
    clues = parse_clues("finance, has a linkedin account")
    assert clue_matches(clues, catalog) == {"PayPal.Me", "LinkedIn"}


def query_of(url):
    return parse_qs(urlsplit(url).query)["q"][0]


def test_searches_combine_the_username_with_each_clue():
    clues = parse_clues("works at microsoft, has a binance account")
    links = build_searches(["realgamer"], clues, DEFAULT_SEARCH_URL)
    assert [link.query for link in links] == [
        '"realgamer"',
        '"realgamer" "microsoft"',
        'site:linkedin.com/in "realgamer" "microsoft"',
        '"realgamer" site:binance.com',
    ]


def test_search_links_are_correctly_encoded():
    links = build_searches(["a&b=c"], parse_clues('plays "chess"'), DEFAULT_SEARCH_URL)
    assert query_of(links[0].url) == '"a&b=c"'


def test_name_and_username_both_get_searches():
    links = build_searches(["Jane Doe", "janed"], [], DEFAULT_SEARCH_URL)
    assert [link.query for link in links] == ['"Jane Doe"', '"janed"']
