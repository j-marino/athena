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
MAX_XOR_BYTES = 256 * 1024
XOR_CRIBS = (b"flag{", b"ctf{", b"FLAG{", b"CTF{", b"picoCTF{", b"HTB{")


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
        for key, value in _single_byte_xor(data, custom):
            hits.setdefault(value, f"XOR with key 0x{key:02x}")
    return [FlagHit(value, how) for value, how in hits.items()]


def _decode_base64(token: bytes) -> bytes | None:
    try:
        return base64.b64decode(token + b"=" * (-len(token) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _single_byte_xor(data: bytes, custom: re.Pattern[bytes] | None) -> list[tuple[int, str]]:
    results = []
    for key in range(1, 256):
        table = bytes(value ^ key for value in range(256))
        transformed = data.translate(table)
        results += [
            (key, value.decode("ascii", "replace"))
            for value in _matches(transformed, custom, False)
        ]
    return results
