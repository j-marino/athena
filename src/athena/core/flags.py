"""Looks for flags, including ones hidden behind simple encodings."""

import base64
import binascii
import codecs
import re
from dataclasses import dataclass

KNOWN_PREFIXES = (
    "flag",
    "ctf",
    "picoctf",
    "htb",
    "thm",
    "ductf",
    "csaw",
    "uiuctf",
    "actf",
    "bctf",
    "hkcert",
    "tryhackme",
)
_BODY = r"\{[^\s{}%\x00-\x1f\x7f-\xff]{2,120}\}"
_KNOWN = re.compile(("(?i)(?:" + "|".join(KNOWN_PREFIXES) + ")" + _BODY).encode())
# Prefixes for competitions Athena doesn't know, which are usually in capitals.
_GENERIC = re.compile(("[A-Z][A-Z0-9_]{1,15}" + _BODY).encode())
_BASE64_TOKEN = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_TOKEN = re.compile(rb"\b(?:[0-9a-fA-F]{2}){8,}\b")
MAX_TOKENS = 500
# Files at least this big have their flag search done by the "flags" recipe, when it can run.
DELEGATE_MIN_BYTES = 1024 * 1024
MAX_XOR_BYTES = 256 * 1024


@dataclass(frozen=True)
class FlagHit:
    value: str
    how: str


def compile_pattern(prefix: str) -> re.Pattern[bytes] | None:
    prefix = prefix.strip().removesuffix("{")
    if not prefix:
        return None
    return re.compile(re.escape(prefix).encode() + _BODY.encode(), re.IGNORECASE)


def _matches(data: bytes, custom: re.Pattern[bytes] | None, generic: bool = True) -> list[bytes]:
    found = _KNOWN.findall(data)
    if custom:
        found += custom.findall(data)
    if generic:
        found += _GENERIC.findall(data)
    return found


def find_flags(
    data: bytes, prefix: str = "", *, source_code: bool = False, try_xor: bool = True
) -> list[FlagHit]:
    """Search directly, then through common transformations.

    Source code skips the loose pattern. `try_xor` is the slow step, so anything that has to be
    fast can leave it out.
    """
    custom = compile_pattern(prefix)
    hits: dict[str, str] = {}

    def record(values: list[bytes], how: str) -> None:
        for value in values:
            hits.setdefault(value.decode("ascii", "replace"), how)

    record(_matches(data, custom, not source_code), "plain text")
    if data.count(b"\x00") * 3 > len(data):
        record(_matches(data.replace(b"\x00", b""), custom), "wide (UTF-16) text")
    record(_matches(data[::-1], custom, False), "reversed")
    rot = codecs.encode(data[:MAX_XOR_BYTES].decode("latin-1"), "rot13").encode("latin-1")
    record(_KNOWN.findall(rot), "ROT13")
    for token in _BASE64_TOKEN.findall(data)[:MAX_TOKENS]:
        decoded = _decode_base64(token)
        if decoded:
            record(_matches(decoded, custom, False), "base64")
    for token in _HEX_TOKEN.findall(data)[:MAX_TOKENS]:
        record(_matches(bytes.fromhex(token.decode()), custom, False), "hex")
    if try_xor and len(data) <= MAX_XOR_BYTES:
        for key, value in _single_byte_xor(data, custom, prefix):
            hits.setdefault(value, f"XOR with key 0x{key:02x}")
    return [FlagHit(value, how) for value, how in hits.items()]


def is_known_flag(value: str, prefix: str = "") -> bool:
    """Whether a flag has a known prefix or this competition's, not just a flag's shape."""
    data = value.encode("utf-8", "replace")
    custom = compile_pattern(prefix)
    return bool(_KNOWN.fullmatch(data) or (custom and custom.fullmatch(data)))


def _decode_base64(token: bytes) -> bytes | None:
    try:
        return base64.b64decode(token + b"=" * (-len(token) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _single_byte_xor(
    data: bytes, custom: re.Pattern[bytes] | None, prefix: str = ""
) -> list[tuple[int, str]]:
    """Find flags XORed with one byte, without trying all 255 keys over the whole file.

    XOR-ing each byte with the next one cancels the key out, so a known prefix like "flag{"
    leaves the same pattern whatever the key was. Finding that pattern gives the key directly,
    and only those keys are tried.
    """
    if len(data) < 2:
        return []
    value = int.from_bytes(data, "big")
    deltas = (value ^ (value >> 8)).to_bytes(len(data), "big")[1:]
    keys: set[int] = set()
    for crib in _xor_cribs(prefix):
        signature = bytes(a ^ b for a, b in zip(crib, crib[1:], strict=False))
        start = deltas.find(signature)
        while start != -1 and len(keys) < 255:
            keys.add(data[start] ^ crib[0])
            start = deltas.find(signature, start + 1)
    keys.discard(0)
    results = []
    for key in sorted(keys):
        transformed = data.translate(bytes(byte ^ key for byte in range(256)))
        results += [
            (key, match.decode("ascii", "replace"))
            for match in _matches(transformed, custom, False)
        ]
    return results


def _xor_cribs(prefix: str) -> set[bytes]:
    prefixes = {*KNOWN_PREFIXES, "picoCTF"}
    custom = prefix.strip().removesuffix("{")
    if custom.isascii() and custom:
        prefixes.add(custom)
    cribs = set()
    for prefix in prefixes:
        for variant in (prefix, prefix.lower(), prefix.upper(), prefix.capitalize()):
            cribs.add(variant.encode("latin-1") + b"{")
    return cribs


_PLACEHOLDER_INSIDE = re.compile(
    r"(?i)(\.{2,}|…+|x{3,}|_{3,}|example|sample|placeholder|fake|dummy|test|"
    r"your[_-]?flag([_-]?here)?|flag[_-]?here|flag|something|text|secret[_-]?here)"
)


def is_placeholder_flag(value: str) -> bool:
    """Whether a flag-shaped string is only an example, like CTF{...} or flag{example}.

    READMEs and source code are full of these, and they shouldn't crowd out a real flag. They're
    still shown, labelled as examples, in case a challenge really uses one.
    """
    inside = value.partition("{")[2].removesuffix("}")
    return not inside or bool(_PLACEHOLDER_INSIDE.fullmatch(inside))
