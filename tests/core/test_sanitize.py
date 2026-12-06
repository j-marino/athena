from athena.core.sanitize import sanitize


def test_strips_ansi_escape_introducer():
    assert "\x1b" not in sanitize("\x1b[31mred\x1b[0m")


def test_strips_c1_controls_and_bidi_overrides():
    assert sanitize("a\x9bb‮c") == "abc"


def test_keeps_newlines_tabs_and_unicode():
    assert sanitize("héllo\n\tワールド") == "héllo\n\tワールド"


def test_normalizes_carriage_returns():
    assert sanitize("a\r\nb\rc") == "a\nb\nc"
