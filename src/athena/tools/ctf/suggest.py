"""What the CTF tool offers the assistant. It only looks at the text, and whether a path exists."""

import re
from pathlib import Path

from athena.core.suggestion import COPY, Suggestion
from athena.domains.ctf.flags import find_flags

TOOL_NAME = "ctf"
ANALYZE = "analyze"
MAX_PATH_LENGTH = 1024
MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G",
    "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N",
    "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U",
    "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1",
    "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9",
}  # fmt: skip
_MORSE_TEXT = re.compile(r"[.\-/ ]+")
_BINARY_TEXT = re.compile(r"(?:[01]{8}\s*){2,}")
_DECIMAL_TEXT = re.compile(r"(?:\d{2,3}[ ,]+){3,}\d{2,3}")


def suggest(text: str) -> list[Suggestion]:
    stripped = text.strip()
    if not stripped:
        return []
    return [
        *_path(stripped),
        *_flags(text),
        *_morse(stripped),
        *_binary(stripped),
        *_decimal(stripped),
    ]


def _path(text: str) -> list[Suggestion]:
    if "\n" in text or len(text) > MAX_PATH_LENGTH or not text.startswith(("/", "~", "./", "../")):
        return []
    try:
        path = Path(text).expanduser()
        exists = path.exists()
    except (OSError, ValueError, RuntimeError):
        return []
    if not exists:
        return []
    note = "Reads it for flags, clues and what to try next. Nothing is run or extracted."
    return [Suggestion(TOOL_NAME, "Analyse for CTF", ANALYZE, str(path), note)]


def _flags(text: str) -> list[Suggestion]:
    hits = find_flags(text.encode("utf-8", "replace")[:65536], try_xor=False)
    return [
        Suggestion(
            TOOL_NAME,
            f"Flag? {hit.value}",
            COPY,
            hit.value,
            f"Found as {hit.how}. Press Enter to copy.",
        )
        for hit in hits[:3]
    ]


def _decoded(title: str, value: str) -> list[Suggestion]:
    return [Suggestion(TOOL_NAME, title, COPY, value, f"Press Enter to copy:\n{value}")]


def _morse(text: str) -> list[Suggestion]:
    if not _MORSE_TEXT.fullmatch(text) or not set(text) & {"."} or not set(text) & {"-"}:
        return []
    words = []
    for word in re.split(r"\s*/\s*", text):
        letters = [MORSE.get(code) for code in word.split()]
        if not letters or None in letters:
            return []
        words.append("".join(letters))
    return _decoded("Decode Morse code", " ".join(words))


def _printable(values: list[int]) -> str | None:
    if all(value in (9, 10, 13) or 32 <= value < 127 for value in values):
        return "".join(chr(value) for value in values)
    return None


def _binary(text: str) -> list[Suggestion]:
    if not _BINARY_TEXT.fullmatch(text):
        return []
    value = _printable([int(group, 2) for group in re.findall(r"[01]{8}", text)])
    return _decoded("Decode binary", value) if value else []


def _decimal(text: str) -> list[Suggestion]:
    if not _DECIMAL_TEXT.fullmatch(text):
        return []
    value = _printable([int(group) for group in re.findall(r"\d+", text)])
    return _decoded("Decode decimal character codes", value) if value else []
