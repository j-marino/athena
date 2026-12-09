"""Peels layered encodings, like base64 inside base64 inside base32, one step at a time.

Each step is recorded, so Athena can show how a flag was reached, which is the useful part for
learning: base64 -> base64 -> base32 -> hex -> ROT13. Nothing here runs anything.
"""

import base64
import binascii
import re
import string
from dataclasses import dataclass
from urllib.parse import unquote

from athena.domains.ctf.flags import KNOWN_PREFIXES, compile_pattern

MAX_DEPTH = 10
MAX_INPUT = 64 * 1024
_PRINTABLE = set(string.printable)
FLAG_SHAPE = re.compile(r"\b[A-Za-z][A-Za-z0-9_]{1,15}\{[^\s{}]{2,120}\}")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_B64URL = re.compile(r"[A-Za-z0-9_-]+={0,2}")
_B32 = re.compile(r"[A-Z2-7]+=*")
_HEX = re.compile(r"(?:0x)?(?:[0-9a-fA-F]{2})+")
_BINARY = re.compile(r"[01]{8}(?:[ ,]?[01]{8})*")
_DECIMAL = re.compile(r"\d{2,3}(?:[ ,]+\d{2,3}){3,}")


@dataclass(frozen=True)
class Step:
    how: str
    text: str


def looks_printable(text: str) -> bool:
    return bool(text) and sum(char in _PRINTABLE for char in text) / len(text) > 0.95


def _decoded(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if looks_printable(text) else None


def _base64(text: str) -> str | None:
    if len(text) < 8 or not _B64.fullmatch(text):
        return None
    try:
        return _decoded(base64.b64decode(text + "=" * (-len(text) % 4), validate=True))
    except (binascii.Error, ValueError):
        return None


def _base64url(text: str) -> str | None:
    if len(text) < 8 or not _B64URL.fullmatch(text) or not re.search(r"[-_]", text):
        return None
    try:
        return _decoded(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except (binascii.Error, ValueError):
        return None


def _base32(text: str) -> str | None:
    if len(text) < 8 or not _B32.fullmatch(text):
        return None
    try:
        return _decoded(base64.b32decode(text + "=" * (-len(text) % 8)))
    except (binascii.Error, ValueError):
        return None


def _hex(text: str) -> str | None:
    if len(text) < 8 or not _HEX.fullmatch(text):
        return None
    try:
        return _decoded(bytes.fromhex(text.removeprefix("0x")))
    except ValueError:
        return None


def _binary(text: str) -> str | None:
    if not _BINARY.fullmatch(text):
        return None
    bits = re.sub(r"[ ,]", "", text)
    return _decoded(bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8)))


def _decimal(text: str) -> str | None:
    if not _DECIMAL.fullmatch(text):
        return None
    values = [int(value) for value in re.split(r"[ ,]+", text)]
    if any(value > 255 for value in values):
        return None
    return _decoded(bytes(values))


def _url(text: str) -> str | None:
    if not re.search(r"%[0-9A-Fa-f]{2}", text):
        return None
    decoded = unquote(text)
    return decoded if decoded != text else None


def _ascii85(text: str) -> str | None:
    if not (text.startswith("<~") and text.endswith("~>")):
        return None
    try:
        return _decoded(base64.a85decode(text, adobe=True))
    except (binascii.Error, ValueError):
        return None


# Tried in order. Hex before base64, since a hex string is also valid base64.
DECODERS = (
    ("hex", _hex),
    ("binary", _binary),
    ("decimal ASCII", _decimal),
    ("base32", _base32),
    ("base64", _base64),
    ("base64url", _base64url),
    ("ascii85", _ascii85),
    ("URL encoding", _url),
)


def _shift(text: str, amount: int) -> str:
    def move(char: str) -> str:
        if "a" <= char <= "z":
            return chr((ord(char) - 97 + amount) % 26 + 97)
        if "A" <= char <= "Z":
            return chr((ord(char) - 65 + amount) % 26 + 65)
        return char

    return "".join(move(char) for char in text)


def wanted(prefix: str) -> re.Pattern[str]:
    """A real flag: a known prefix, or this competition's, then {...}."""
    names = [re.escape(name) for name in KNOWN_PREFIXES]
    custom = prefix.strip().removesuffix("{")
    if custom:
        names.append(re.escape(custom))
    return re.compile(r"(?i)\b(?:" + "|".join(names) + r")\{[^\s{}]{2,120}\}")


def _final_touches(text: str, wanted: re.Pattern[str]) -> Step | None:
    """A Caesar shift or reversal that turns a flag-shaped string into a real flag."""
    if wanted.search(text):
        return None
    if FLAG_SHAPE.search(text) or FLAG_SHAPE.search(text[::-1]):
        for amount in range(1, 26):
            shifted = _shift(text, amount)
            if wanted.search(shifted):
                name = "ROT13" if amount == 13 else f"Caesar shift of {26 - amount}"
                return Step(name, shifted)
        if wanted.search(text[::-1]):
            return Step("reversed", text[::-1])
    return None


def peel(text: str, flag_prefix: str = "") -> list[Step]:
    """The chain of decodings from text, ending at a flag if one is reached.

    Only chains that end in a flag or go at least two layers deep are worth showing, so callers
    usually check that.
    """
    goal = wanted(flag_prefix)
    current = text.strip()[:MAX_INPUT]
    steps: list[Step] = []
    for _ in range(MAX_DEPTH):
        if goal.search(current):
            break
        touch = _final_touches(current, goal)
        if touch:
            steps.append(touch)
            break
        compact = re.sub(r"\s+", "", current) if len(current) > 16 else current
        for how, decode in DECODERS:
            result = decode(compact) or (decode(current) if compact != current else None)
            if result is not None and result.strip() and result != current:
                steps.append(Step(how, result.strip()))
                current = result.strip()
                break
        else:
            break
    return steps


def shifted_flag(text: str) -> list[tuple[int, str]]:
    """For a flag-shaped string with an unknown prefix, each Caesar shift of its first word."""
    match = FLAG_SHAPE.search(text)
    if not match or wanted("").search(text):
        return []
    word = match.group().split("{", 1)[0]
    if not word.isalpha():
        return []
    full = {amount: _shift(match.group(), amount) for amount in range(1, 26)}
    return [(amount, full[amount] if amount == 13 else _shift(word, amount)) for amount in full]


def flag_in(steps: list[Step], flag_prefix: str = "") -> str | None:
    if not steps:
        return None
    match = wanted(flag_prefix).search(steps[-1].text)
    return match.group() if match else None


def describe(steps: list[Step], limit: int = 120) -> str:
    """The chain as text a learner can follow, with each layer's output shortened."""
    route = " -> ".join(step.how for step in steps)
    lines = [f"Decoded in {len(steps)} layers: {route}", ""]
    for number, step in enumerate(steps, 1):
        shown = step.text if len(step.text) <= limit else step.text[:limit] + "..."
        lines.append(f"{number}. {step.how}: {shown}")
    return "\n".join(lines)


__all__ = ["Step", "describe", "flag_in", "peel", "compile_pattern"]
