"""Works out what a file really is from its content, since the extension can lie."""

from pathlib import PurePath

MAGICS = (
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xca\xfe\xba\xbe", "class"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"BM", "bmp"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\xd4\xc3\xb2\xa1", "pcap"),
    (b"\xa1\xb2\xc3\xd4", "pcap"),
    (b"\x0a\x0d\x0d\x0a", "pcapng"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"\x00asm", "wasm"),
    (b"ID3", "mp3"),
    (b"\xff\xfb", "mp3"),
    (b"fLaC", "audio"),
    (b"OggS", "audio"),
)
MEMORY_EXTENSIONS = {".vmem", ".dmp", ".mem", ".raw", ".lime"}
DISK_EXTENSIONS = {".img", ".dd", ".e01", ".vmdk", ".vhd", ".qcow2", ".iso"}
SOURCE_EXTENSIONS = {
    ".py": "python",
    ".sage": "python",
    ".c": "c",
    ".h": "c",
    ".cpp": "c",
    ".php": "php",
    ".js": "javascript",
    ".ts": "javascript",
    ".sol": "solidity",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby",
    ".sh": "shell",
    ".html": "html",
}


def identify(name: str, data: bytes) -> str:
    for magic, kind in MAGICS:
        if data.startswith(magic):
            return kind
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data[4:8] == b"ftyp" or data[:4] == b"\x1a\x45\xdf\xa3" or data[8:12] == b"AVI ":
        return "video"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    extension = PurePath(name).suffix.casefold()
    if extension == ".pyc":
        return "pyc"
    if extension in MEMORY_EXTENSIONS:
        return "memory"
    if extension in DISK_EXTENSIONS:
        return "disk"
    return "text" if is_text(data) else "binary"


def is_text(data: bytes) -> bool:
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A multi-byte character can be cut off at the end of the sample.
        return exc.start >= len(sample) - 3
    return True


def source_language(name: str) -> str | None:
    return SOURCE_EXTENSIONS.get(PurePath(name).suffix.casefold())
