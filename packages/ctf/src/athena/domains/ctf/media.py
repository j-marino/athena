"""Reading media file structures. Everything here only parses bytes already in memory."""

import struct
import zlib
from dataclasses import dataclass


@dataclass(frozen=True)
class PngChunk:
    name: bytes
    body: bytes
    checksum_ok: bool


def walk_png(data: bytes) -> tuple[list[PngChunk], int | None]:
    """Return a PNG's chunks, and where the image ends if its end marker is present."""
    chunks = []
    offset = 8
    while offset + 12 <= len(data):
        length = struct.unpack_from(">I", data, offset)[0]
        if offset + 12 + length > len(data):
            break
        name = data[offset + 4 : offset + 8]
        body = data[offset + 8 : offset + 8 + length]
        stored = struct.unpack_from(">I", data, offset + 8 + length)[0]
        chunks.append(PngChunk(name, body, zlib.crc32(name + body) & 0xFFFFFFFF == stored))
        offset += 12 + length
        if name == b"IEND":
            return chunks, offset
    return chunks, None
