"""What a level you added can send to your real terminal."""

import pytest

from athena.tools.games.escapes import EscapeFilter

ESC = b"\x1b"
ST = ESC + b"\\"
BEL = b"\x07"


def filtered(data: bytes) -> bytes:
    return EscapeFilter().feed(data)


@pytest.mark.parametrize(
    "kept",
    [
        b"plain text\r\n",
        "café ☃".encode(),
        ESC + b"[31mred" + ESC + b"[0m",
        ESC + b"[1;38;5;208mcolour",
        ESC + b"[2J" + ESC + b"[H",  # Clear the screen and go home.
        ESC + b"[?1049h" + ESC + b"[?1049l",  # The alternate screen, for less and vim.
        ESC + b"[?25l" + ESC + b"[?25h",  # Hide and show the cursor.
        ESC + b"(B",  # The character set.
        ESC + b"]0;a title" + BEL,
        ESC + b"]2;a title" + BEL,
    ],
)
def test_ordinary_terminal_use_passes(kept):
    assert filtered(kept) == kept


@pytest.mark.parametrize(
    "dropped",
    [
        # Writing to your clipboard, by each way of ending it.
        ESC + b"]52;c;aGVsbG8=" + BEL,
        ESC + b"]52;c;aGVsbG8=" + ST,
        # Asking what's on your clipboard, or your terminal's colours.
        ESC + b"]52;c;?" + BEL,
        ESC + b"]10;?" + BEL,
        ESC + b"]4;1;?" + BEL,
        # A hyperlink can show one address and go to another.
        ESC + b"]8;;https://example.invalid" + ST,
        # Control strings.
        ESC + b"Psome device control" + ST,
        ESC + b"_application" + ST,
        ESC + b"^privacy message" + ST,
        ESC + b"Xstart of string" + ST,
        # Queries the terminal answers as if you had typed the reply.
        ESC + b"[6n",
        ESC + b"[5n",
        ESC + b"[c",
        ESC + b"[>c",
        ESC + b"[=c",
        ESC + b"[21t",
        ESC + b"[>q",
        ESC + b"[?u",
        ESC + b"[?2026$p",
        ESC + b"Z",
        # Their single-character forms, as UTF-8.
        "\u009b6n".encode(),
        "\u009d52;c;aGVsbG8=\u0007".encode(),
        "\u0090data\u001b\\".encode(),
    ],
)
def test_clipboard_writes_replies_and_control_strings_are_dropped(dropped):
    assert filtered(b"ke" + dropped + b"ep") == b"keep"


def test_a_sequence_split_across_reads_is_still_caught():
    whole = b"before" + ESC + b"]52;c;aGVsbG8=" + BEL + ESC + b"[31mred" + ESC + b"[6nafter"
    expected = b"before" + ESC + b"[31mredafter"
    for cut in range(len(whole)):
        escapes = EscapeFilter()
        assert escapes.feed(whole[:cut]) + escapes.feed(whole[cut:]) == expected, cut
    escapes = EscapeFilter()
    assert b"".join(escapes.feed(bytes([byte])) for byte in whole) == expected


def test_an_endless_string_cannot_use_up_memory():
    escapes = EscapeFilter()
    assert escapes.feed(ESC + b"]52;c;" + b"A" * (2 * 1024 * 1024)) == b""
    assert len(escapes._held) <= 64 * 1024
    assert escapes.feed(BEL + b"after") == b"after"


def test_an_unfinished_string_does_not_swallow_a_new_escape_for_good():
    assert filtered(ESC + b"]52;c;abc" + ESC + b"[31mred") == ESC + b"[31mred"


def test_a_cancelled_sequence_is_not_passed_on_in_pieces():
    assert filtered(ESC + b"[12\x18text") == b"text"
    assert filtered(ESC + b"[" + b"1" * 1000 + b"text") == b"ext"
