"""Checks that look one step further: a file whose name lies about its type, encodings in
layers, and the files inside an archive. Nothing is run, and nothing is written to disk.
"""

import bz2
import gzip
import io
import lzma
import re
import shlex
import tarfile
import zipfile
from collections.abc import Callable, Iterator
from pathlib import PurePath

from athena.core.findings import Finding
from athena.core.sanitize import sanitize
from athena.domains.ctf import layers

# What an extension promises, against what identify() found.
EXPECTED = {
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".png": "png",
    ".gif": "gif",
    ".bmp": "bmp",
    ".pdf": "pdf",
    ".zip": "zip",
    ".gz": "gzip",
    ".tar": "tar",
    ".mp3": "mp3",
    ".wav": "wav",
    ".txt": "text",
    ".exe": "pe",
    ".pcap": "pcap",
}
NAMES = {
    "jpeg": "a JPEG image",
    "png": "a PNG image",
    "gif": "a GIF image",
    "bmp": "a BMP image",
    "pdf": "a PDF",
    "zip": "a ZIP archive",
    "gzip": "gzip-compressed data",
    "bzip2": "bzip2-compressed data",
    "xz": "xz-compressed data",
    "7z": "a 7z archive",
    "rar": "a RAR archive",
    "tar": "a tar archive",
    "elf": "a Linux program (ELF)",
    "pe": "a Windows program",
    "mp3": "MP3 audio",
    "wav": "WAV audio",
    "pcap": "a network capture",
    "pcapng": "a network capture",
    "sqlite": "an SQLite database",
    "text": "plain text",
}
RENAME = {"zip": ".zip", "gzip": ".gz", "tar": ".tar", "png": ".png", "jpeg": ".jpg", "pdf": ".pdf"}
IMAGE_KINDS = {"jpeg", "png", "gif", "bmp"}
MAX_TOKENS = 20
MAX_MEMBERS = 50
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 3
_TOKEN = re.compile(r"[A-Za-z0-9+/=_%<>~-]{16,}|(?:[01]{8}[ ,]?){4,}|(?:\d{2,3}[ ,]+){4,}\d{2,3}")


def extension_mismatch(path: PurePath, relative: str, kind: str, data: bytes) -> list[Finding]:
    """A file whose extension says one thing and whose first bytes say another."""
    expected = EXPECTED.get(path.suffix.casefold())
    if expected is None or kind == expected or (expected == "text" and kind in ("text",)):
        return []
    really = NAMES.get(kind)
    magic = " ".join(f"{byte:02x}" for byte in data[:4])
    if really is None:
        if expected not in IMAGE_KINDS:
            return []
        return [
            Finding(
                relative,
                "clue",
                "forensics",
                f"Its first bytes aren't a real {path.suffix} header",
                f"It's named {path.suffix}, but it starts with {magic}, which isn't how "
                f"{NAMES[expected]} starts. The header may have been damaged on purpose. Compare "
                "it with a real file's first bytes, and fix them in a hex editor.",
                (f"xxd {_q(path)} | head -4",),
                rule="ctf.file.bad_header",
            )
        ]
    rename = RENAME.get(kind)
    commands = [f"file {_q(path)}"]
    if rename:
        target = path.with_suffix(rename).name
        commands.append(f"cp {_q(path)} {_q(target)}")
    return [
        Finding(
            relative,
            "clue",
            "forensics",
            f"It's really {really}, not {NAMES.get(expected, path.suffix)}",
            f"The name ends in {path.suffix}, but the first bytes ({magic}) say it's {really}. "
            "An extension is only part of the name, and tools like 'file' read these \"magic "
            'bytes" instead. Treat it as what it really is.',
            tuple(commands),
            rule="ctf.file.disguised",
        )
    ]


def layered_text(relative: str, data: bytes, prefix: str) -> list[Finding]:
    """Encoded strings in a text file, decoded through every layer they have."""
    text = data[: layers.MAX_INPUT].decode("utf-8", "replace")
    candidates = [text.strip()] if len(text.split()) <= 8 else []
    candidates += [match.group().strip() for match in _TOKEN.finditer(text)][:MAX_TOKENS]
    results, seen = [], set()
    for candidate in candidates:
        if candidate in seen or len(candidate) < 8:
            continue
        seen.add(candidate)
        steps = layers.peel(candidate, prefix)
        flag = layers.flag_in(steps, prefix)
        if flag:
            results.append(
                Finding(
                    relative,
                    "flag",
                    "misc",
                    sanitize(flag),
                    sanitize(layers.describe(steps))
                    + "\nCheck it before submitting. Peeling layers like this by hand is good "
                    "practice: CyberChef shows each step too.",
                )
            )
            break
        if len(steps) >= 2:
            results.append(
                Finding(
                    relative,
                    "clue",
                    "misc",
                    f"Decodes through {len(steps)} layers",
                    sanitize(layers.describe(steps))
                    + "\nThe last layer didn't decode further. It may be a cipher next.",
                    rule="ctf.decode.layers",
                )
            )
        shifts = layers.shifted_flag(steps[-1].text if steps else candidate)
        if shifts and not flag:
            listing = ", ".join(f"{amount}: {value}" for amount, value in shifts[:25])
            results.append(
                Finding(
                    relative,
                    "clue",
                    "crypto",
                    "Looks like a flag with its letters shifted",
                    f"{sanitize(steps[-1].text if steps else candidate)[:200]}\nThe braces and "
                    "digits are in place but the letters are scrambled, which is what ROT13 or a "
                    f"Caesar shift does. Each shift of the first word: {sanitize(listing)}",
                    rule="ctf.decode.shifted_flag",
                )
            )
    return results


def archive_members(
    path: PurePath,
    relative: str,
    kind: str,
    data: bytes,
    analyse: Callable[[PurePath, str, bytes, int], Iterator[Finding]],
    depth: int = 1,
) -> Iterator[Finding]:
    """Read the files inside an archive in memory, and analyse each like any other file.

    Nothing is written to disk. Sizes are capped, so a decompression bomb can't fill memory.
    """
    if depth > MAX_DEPTH:
        return
    total = 0
    for name, content, size in _members(kind, data):
        total += len(content)
        if total > MAX_TOTAL_BYTES:
            yield Finding(
                relative,
                "warning",
                "forensics",
                "Only part of the archive was read",
                f"Athena reads up to {MAX_TOTAL_BYTES // (1024 * 1024)} MB from inside archives.",
            )
            return
        inner = f"{relative}!{sanitize(name)}"
        for finding in analyse(PurePath(name), inner, content, size):
            note = "Found inside the archive, read in memory. Nothing was extracted."
            yield Finding(
                finding.path,
                finding.kind,
                finding.category,
                finding.title,
                f"{finding.detail}\n{note}".strip(),
                (),  # Its commands would point at a file that doesn't exist yet.
            )


def _members(kind: str, data: bytes) -> Iterator[tuple[str, bytes, int]]:
    try:
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist()[:MAX_MEMBERS]:
                    if info.is_dir() or info.flag_bits & 1 or info.file_size > MAX_MEMBER_BYTES:
                        continue
                    with archive.open(info) as member:
                        yield info.filename, member.read(MAX_MEMBER_BYTES), info.file_size
        elif kind == "tar":
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
                for count, member in enumerate(archive):
                    if count >= MAX_MEMBERS:
                        break
                    if not member.isreg() or member.size > MAX_MEMBER_BYTES:
                        continue
                    source = archive.extractfile(member)
                    if source is not None:
                        yield member.name, source.read(MAX_MEMBER_BYTES), member.size
        elif kind in ("gzip", "bzip2", "xz"):
            opener = {"gzip": gzip.GzipFile, "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[kind]
            with opener(fileobj=io.BytesIO(data)) as source:
                content = source.read(MAX_MEMBER_BYTES + 1)
            if len(content) <= MAX_MEMBER_BYTES:
                yield "(decompressed)", content, len(content)
    except (
        zipfile.BadZipFile,
        tarfile.TarError,
        OSError,
        EOFError,
        ValueError,
        lzma.LZMAError,
        NotImplementedError,
        RuntimeError,
    ):
        return


def _q(path: PurePath | str) -> str:
    return shlex.quote(path.name if isinstance(path, PurePath) else path)
