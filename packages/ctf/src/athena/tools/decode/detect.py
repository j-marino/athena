"""Recognises encoded text and hashes. Everything here is local, and nothing is cracked."""

import base64
import binascii
import json
import re
from urllib.parse import unquote

from athena.core.suggestion import COPY, Suggestion
from athena.domains.ctf import layers

TOOL_NAME = "decode"
MIN_BASE64_LENGTH = 16
MIN_HEX_LENGTH = 8

_BASE64 = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_HEX = re.compile(r"(?:0[xX])?[0-9a-fA-F]+")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
HASH_LENGTHS = {
    32: ("MD5", "NTLM"),
    40: ("SHA-1",),
    56: ("SHA-224",),
    64: ("SHA-256",),
    96: ("SHA-384",),
    128: ("SHA-512",),
}
CRYPT_PREFIXES = {
    "$2a$": "bcrypt",
    "$2b$": "bcrypt",
    "$2y$": "bcrypt",
    "$1$": "md5crypt",
    "$5$": "sha256crypt",
    "$6$": "sha512crypt",
    "$argon2": "Argon2",
    "$y$": "yescrypt",
}


def suggest(text: str, flag_prefix: str = "") -> list[Suggestion]:
    text = text.strip()
    layered = _layers(text, flag_prefix)
    if not text or len(text.split()) > 1:
        return [*layered, *_percent_encoded(text)]
    return [
        *layered,
        *_jwt(text),
        *_crypt_hash(text),
        *_plain_hash(text),
        *_hex(text),
        *_base64(text),
        *_percent_encoded(text),
    ]


_OTHER_LAYERS = {"base32", "binary", "decimal ASCII", "ascii85", "base64url"}


def _layers(text: str, flag_prefix: str = "") -> list[Suggestion]:
    """Several layers at once, or single encodings the other checks don't cover."""
    if len(text) > layers.MAX_INPUT:
        return []
    steps = layers.peel(text, flag_prefix)
    found = []
    if len(steps) >= 2 or layers.flag_in(steps, flag_prefix):
        route = " -> ".join(step.how for step in steps)
        title = f"Decode all {len(steps)} layers ({route})" if len(steps) > 1 else f"Decode {route}"
        found.append(Suggestion(TOOL_NAME, title, COPY, steps[-1].text, layers.describe(steps)))
    elif steps and steps[0].how in _OTHER_LAYERS:
        found.append(_decoded(f"Decode {steps[0].how}", steps[0].text))
    last = steps[-1].text if steps else text
    if not layers.flag_in(steps, flag_prefix) and (shifted := layers.shifted_flag(last)):
        found.append(shifted_suggestion(last, shifted))
    return found


def shifted_suggestion(text: str, shifts: list[tuple[int, str]]) -> Suggestion:
    rot13 = dict(shifts)[13]
    listing = "\n".join(f"shift {amount:2}: {value}" for amount, value in shifts)
    return Suggestion(
        TOOL_NAME,
        "It looks like a flag with its letters shifted. Try ROT13",
        COPY,
        rot13,
        "The braces and digits are in place but the letters look scrambled, which is what a "
        f"Caesar cipher or ROT13 does. Every shift of the first word:\n{listing}\n"
        "Pick the one that reads as this competition's flag prefix. Use --flag-prefix to have "
        "Athena pick it for you.",
    )


def _decoded(title: str, value: str) -> Suggestion:
    return Suggestion(TOOL_NAME, title, COPY, value, f"Press Enter to copy:\n{value}")


def _readable(data: bytes) -> str | None:
    """Return the text only if it's clearly meant as text, as most random data won't be."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text.strip() or not all(char.isprintable() or char in "\n\r\t" for char in text):
        return None
    return text


def _base64(text: str) -> list[Suggestion]:
    if len(text) < MIN_BASE64_LENGTH or not _BASE64.fullmatch(text):
        return []
    decoded = _decode_base64(text)
    readable = _readable(decoded) if decoded else None
    return [_decoded("Decode base64", readable)] if readable else []


def _decode_base64(text: str) -> bytes | None:
    normalised = text.replace("-", "+").replace("_", "/").rstrip("=")
    if len(normalised) % 4 == 1:
        return None
    try:
        return base64.b64decode(normalised + "=" * (-len(normalised) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _hex(text: str) -> list[Suggestion]:
    if not _HEX.fullmatch(text):
        return []
    digits = text[2:] if text[:2].lower() == "0x" else text
    if len(digits) < MIN_HEX_LENGTH or len(digits) % 2:
        return []
    readable = _readable(bytes.fromhex(digits))
    return [_decoded("Decode hex", readable)] if readable else []


def _percent_encoded(text: str) -> list[Suggestion]:
    if not _PERCENT.search(text):
        return []
    decoded = unquote(text)
    return [_decoded("Decode URL encoding", decoded)] if decoded != text else []


def _jwt(text: str) -> list[Suggestion]:
    if not _JWT.fullmatch(text):
        return []
    header_text, payload_text, _signature = text.split(".")
    header = _json_part(header_text)
    payload = _json_part(payload_text)
    if not isinstance(header, dict) or "alg" not in header or payload is None:
        return []
    decoded = json.dumps({"header": header, "payload": payload}, indent=2, ensure_ascii=False)
    preview = f"The signature wasn't checked, so this could be forged.\n{decoded}"
    return [Suggestion(TOOL_NAME, "Decode JWT", COPY, decoded, preview)]


def _json_part(part: str) -> object:
    decoded = _decode_base64(part)
    if decoded is None:
        return None
    try:
        return json.loads(decoded)
    except ValueError:
        return None


def _crypt_hash(text: str) -> list[Suggestion]:
    for prefix, name in CRYPT_PREFIXES.items():
        if text.startswith(prefix):
            return [_hash_info(f"Could be a {name} hash", f"Its format matches {name}.")]
    return []


def _plain_hash(text: str) -> list[Suggestion]:
    if not _HEX.fullmatch(text) or text[:2].lower() == "0x":
        return []
    names = HASH_LENGTHS.get(len(text))
    if not names:
        return []
    joined = " or ".join(names)
    return [_hash_info(f"Could be {joined}", f"Length is only a hint: {len(text)} hex characters.")]


def _hash_info(title: str, preview: str) -> Suggestion:
    return Suggestion(TOOL_NAME, title, preview=preview)
