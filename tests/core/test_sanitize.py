from athena.core.sanitize import sanitize


def test_strips_ansi_escape_introducer():
    assert "\x1b" not in sanitize("\x1b[31mred\x1b[0m")


def test_strips_c1_controls_and_bidi_overrides():
    assert sanitize("a\x9bb‮c") == "abc"


def test_keeps_newlines_tabs_and_unicode():
    assert sanitize("héllo\n\tワールド") == "héllo\n\tワールド"


def test_normalizes_carriage_returns():
    assert sanitize("a\r\nb\rc") == "a\nb\nc"


def test_colour_codes_from_tools_are_removed_whole():
    from athena.core.sanitize import strip_ansi

    coloured = "\x1b[33mPartial RELRO\x1b[m  \x1b[31mNo canary found\x1b[m \x1b]8;;https://x\x07link\x1b]8;;\x07"
    assert sanitize(strip_ansi(coloured)) == "Partial RELRO  No canary found link"
