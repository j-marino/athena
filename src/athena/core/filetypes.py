"""Names for kinds of file, from their first bytes and extension. Recipes use these in `when`."""

from pathlib import Path

HEAD_BYTES = 4096
# Checked in order. Each is (offset, magic bytes, kind).
_MAGIC = (
    (0, b"\xff\xd8\xff", "jpeg"),
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"GIF8", "gif"),
    (0, b"BM", "bmp"),
    (0, b"II*\x00", "tiff"),
    (0, b"MM\x00*", "tiff"),
    (0, b"RIFF", "riff"),
    (0, b"ID3", "mp3"),
    (0, b"fLaC", "flac"),
    (0, b"OggS", "ogg"),
    (4, b"ftyp", "mp4"),
    (0, b"\x1aE\xdf\xa3", "mkv"),
    (0, b"PK\x03\x04", "zip"),
    (0, b"\x1f\x8b", "gzip"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"BZh", "bzip2"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"Rar!", "rar"),
    (257, b"ustar", "tar"),
    (0, b"%PDF", "pdf"),
    (0, b"\x7fELF", "elf"),
    (0, b"MZ", "pe"),
    (0, b"\xd4\xc3\xb2\xa1", "pcap"),
    (0, b"\xa1\xb2\xc3\xd4", "pcap"),
    (0, b"\x0a\x0d\x0d\x0a", "pcapng"),
    (0, b"SQLite format 3", "sqlite"),
    (0, b"gimp xcf", "xcf"),
)
GROUPS = {
    "image": {"jpeg", "png", "gif", "bmp", "tiff", "webp", "xcf"},
    "audio": {"mp3", "wav", "flac", "ogg"},
    "video": {"mp4", "mkv", "avi"},
    "archive": {"zip", "gzip", "7z", "bzip2", "xz", "rar", "tar"},
    "executable": {"elf", "pe"},
    "capture": {"pcap", "pcapng"},
}
GROUPS["media"] = GROUPS["image"] | GROUPS["audio"] | GROUPS["video"]
KNOWN = {kind for _offset, _magic, kind in _MAGIC} | {"wav", "avi", "webp", "text", "binary"}
KNOWN |= set(GROUPS) | {"any"}


def kinds_of(name: str, head: bytes) -> set[str]:
    """Every name a recipe's `when` could use for this file, including its extension."""
    kinds = {"any"}
    suffix = Path(name).suffix.casefold()
    if suffix:
        kinds.add(suffix)
    for offset, magic, kind in _MAGIC:
        if head[offset : offset + len(magic)] == magic:
            kinds.add(kind)
            break
    if "riff" in kinds:
        kinds.add({b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp"}.get(head[8:12], "riff"))
    if head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        kinds.add("mp3")
    kinds.add("text" if _looks_like_text(head) else "binary")
    for group, members in GROUPS.items():
        if kinds & members:
            kinds.add(group)
    return kinds


def _looks_like_text(head: bytes) -> bool:
    if not head or b"\x00" in head:
        return not head
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A multi-byte character can be cut off at the end of the sample.
        return exc.start >= len(head) - 3
    return True


# What an extension promises. Used to notice files whose name lies about what they are.
_PROMISED = {
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".png": "png",
    ".gif": "gif",
    ".bmp": "bmp",
    ".pdf": "pdf",
    ".zip": "zip",
    ".gz": "gzip",
    ".tar": "tar",
    ".7z": "7z",
    ".mp3": "mp3",
    ".wav": "wav",
    ".mp4": "mp4",
    ".pcap": "pcap",
    ".txt": "text",
}
_DESCRIPTIONS = {
    "jpeg": "a JPEG image",
    "png": "a PNG image",
    "gif": "a GIF image",
    "bmp": "a BMP image",
    "pdf": "a PDF",
    "zip": "a ZIP archive",
    "gzip": "gzip data",
    "tar": "a tar archive",
    "7z": "a 7z archive",
    "rar": "a RAR archive",
    "mp3": "MP3 audio",
    "wav": "WAV audio",
    "mp4": "an MP4 video",
    "pcap": "a network capture",
    "pcapng": "a network capture",
    "elf": "a Linux program",
    "pe": "a Windows program",
    "sqlite": "an SQLite database",
    "bzip2": "bzip2 data",
    "xz": "xz data",
    "text": "plain text",
}


def mismatch(name: str, head: bytes) -> tuple[str, str] | None:
    """(what the name says, what it really is) when they differ, like a ZIP named .jpg."""
    promised = _PROMISED.get(Path(name).suffix.casefold())
    if promised is None:
        return None
    kinds = kinds_of(name, head)
    real = next((kind for kind in _DESCRIPTIONS if kind in kinds and kind != "text"), None)
    if real is None or real == promised:
        return None
    return _DESCRIPTIONS.get(promised, promised), _DESCRIPTIONS[real]
