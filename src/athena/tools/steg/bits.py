"""Reads hidden bits out of raw samples, entirely in memory. Nothing is written or run."""

import re
from dataclasses import dataclass

from athena.domains.ctf.flags import find_flags

MAX_BITS = 4_000_000
MIN_TEXT = 24
# Repeating bit patterns decode to runs like "UUUU", which are readable but aren't text.
MIN_DISTINCT_CHARACTERS = 8
_LSB_TABLE = bytes(48 + (value & 1) for value in range(256))
_TEXT_RUN = re.compile(rb"[\x20-\x7e\t\r\n]{%d,}" % MIN_TEXT)
HIDDEN_SIGNATURES = (
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"%PDF-", "PDF"),
    (b"\x7fELF", "ELF binary"),
    (b"GIF89a", "GIF image"),
)


@dataclass(frozen=True)
class HiddenData:
    how: str
    kind: str  # "flag", "text" or "file"
    value: str


def lsb_bytes(samples: bytes) -> bytes:
    """Join each sample's lowest bit into bytes, most significant bit first."""
    bits = samples[:MAX_BITS].translate(_LSB_TABLE)
    usable = len(bits) - len(bits) % 8
    if not usable:
        return b""
    return int(bits[:usable], 2).to_bytes(usable // 8, "big")


def bits_to_bytes(bits: list[int]) -> bytes:
    usable = len(bits) - len(bits) % 8
    if not usable:
        return b""
    return int("".join(map(str, bits[:usable])), 2).to_bytes(usable // 8, "big")


def inspect(data: bytes, how: str, prefix: str = "") -> list[HiddenData]:
    """Look for what normal data wouldn't contain. Noise rarely has long readable runs."""
    results = [
        HiddenData(how, "flag", hit.value)
        for hit in find_flags(data[:65536], prefix, try_xor=False)
    ]
    for signature, label in HIDDEN_SIGNATURES:
        if data.startswith(signature):
            results.append(HiddenData(how, "file", label))
    if not any(result.kind == "flag" for result in results):
        for match in _TEXT_RUN.finditer(data[:65536]):
            if len(set(match.group())) >= MIN_DISTINCT_CHARACTERS:
                results.append(HiddenData(how, "text", match.group().decode("ascii")[:300]))
                break
    return results
