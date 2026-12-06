import pytest

from athena.tools.osint.names import InvalidNameError, is_name, username_variants, validate_name
from athena.tools.osint.settings import Settings


@pytest.mark.parametrize(
    ("text", "expected"),
    [("Jane Doe", True), ("  Jane   Doe ", True), ("realgamer", False), ("", False), ("  ", False)],
)
def test_is_name(text, expected):
    assert is_name(text) is expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Jane Doe", "Jane Doe"),
        ("  Jane    Doe ", "Jane Doe"),
        ("Zo\u00eb O\u2019Brien", "Zo\u00eb O\u2019Brien"),
        ("Jean-Luc Picard", "Jean-Luc Picard"),
        ("Mary J. Blige", "Mary J. Blige"),
        ("\u738b \u82b3", "\u738b \u82b3"),
        ("D\u2019Arcy Smith", "D\u2019Arcy Smith"),
    ],
)
def test_valid_names(name, expected):
    assert validate_name(name) == expected


@pytest.mark.parametrize(
    "name",
    [
        "Jane",
        "",
        "Jane 123",
        "Jane <b>",
        "Jane\x1b[2J Doe",
        "a/b c",
        "x y" * 60,
        "Jane & Doe",
        "- -",
    ],
)
def test_invalid_names(name):
    with pytest.raises(InvalidNameError):
        validate_name(name)


def test_variants_for_a_simple_name():
    assert username_variants("Jane Doe") == [
        "janedoe",
        "jane.doe",
        "jane_doe",
        "jane-doe",
        "jdoe",
        "janed",
    ]


def test_variants_use_first_and_last_with_one_full_form():
    variants = username_variants("Mary Ann Smith")
    assert variants[0] == "marysmith"
    assert "maryannsmith" in variants


def test_variants_strip_accents_and_punctuation():
    assert username_variants("Zo\u00eb O\u2019Brien")[0] == "zoeobrien"


def test_names_with_no_latin_form_give_no_variants():
    assert username_variants("\u738b \u82b3") == []


def test_every_variant_is_a_valid_username():
    from athena.tools.osint.lookup import validate_username

    for name in ("Jane Doe", "Zo\u00eb O\u2019Brien", "Jean-Luc van der Berg"):
        for variant in username_variants(name):
            assert validate_username(variant) == variant


def test_people_search_links_are_encoded():
    links = dict(Settings().major_name_links("Zo\u00eb & Co"))
    assert links["LinkedIn"].endswith("keywords=Zo%C3%AB%20%26%20Co")


def test_sites_without_a_people_search_use_a_web_search():
    links = dict(Settings().major_name_links("Jane Doe"))
    assert links["Instagram"].startswith("https://duckduckgo.com/?q=")
    assert "site%3Ainstagram.com" in links["Instagram"]


def test_custom_sites_get_a_web_search():
    settings = Settings({"GitHub": "https://github.com/{account}"})
    links = dict(settings.major_name_links("Jane Doe"))
    assert "site%3Agithub.com" in links["GitHub"]
