"""Reading a found stick's image: from what's on it to findings (docs/recon-plan.md, 4.4).

The image is a challenge file like any other. It's never run and never mounted. This module reads
it as plain bytes, with caps on everything: the partition table, FAT directories (the most common
filesystem on a stick), and a few bytes of each file to tell what it really is. Other filesystems,
like NTFS or exFAT, are read by Sleuth Kit's `fls` in the sandbox instead, and `entries_from_fls`
turns its listing into the same entries.

`scan` is what runs in the sandboxed worker (`core/isolated.py`). It sends back only findings, as
checked JSON. The tool turns them into recon findings, adding severity and commands from `RULES`
itself, so the worker never chooses either.

Names on a stick were chosen by whoever made it. They're shown through `sanitize`, and never put
in a command. Owner clues (an author's name in a document, a name in a path) are shown and never
stored: nothing here writes anything down.
"""

import io
import re
import struct
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from athena.core import distro
from athena.core.findings import Finding as FileFinding

SECTOR = 512
MAX_PARTITIONS = 64
MAX_ENTRIES = 20_000
MAX_DEPTH = 16
MAX_FAT_BYTES = 64 * 1024 * 1024
MAX_DIR_BYTES = 4 * 1024 * 1024
HEAD_BYTES = 512
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
MAX_ZIP_MEMBERS = 2_000
MAX_SPARE_SCAN = 64 * 1024 * 1024
MAX_LISTED = 12
MAX_OFFSET = 2**40  # In sectors: half an exabyte, far past any stick.

# Parts of a finding the worker sends back. The tool adds the rest.
CATEGORY = "forensics"
META_READ = "recon.image.read"
META_UNREAD = "recon.image.unread"

# Severity and confidence for each rule, so the sandboxed worker never decides how bad a thing is.
RULES = {
    "recon.image.autorun": ("high", "certain", "A file with this name is on the stick."),
    "recon.image.executables": ("medium", "likely", "From each file's name and first bytes."),
    "recon.image.disguised": ("high", "likely", "From the file's name and first bytes."),
    "recon.image.hidden_or_deleted": ("low", "certain", "From the filesystem's own records."),
    "recon.image.owner_clues": ("info", "possible", "Names written in files and folders."),
    "recon.image.spare_space": ("medium", "likely", "Bytes after the last partition."),
    "recon.image.partitions": ("info", "certain", "Read from the image's partition table."),
    META_READ: ("info", "certain", "Read from the image in the sandbox."),
    META_UNREAD: ("info", "certain", "Python couldn't read this filesystem."),
}

_EXECUTABLE = {
    ".exe": "a Windows program",
    ".com": "a Windows program",
    ".scr": "a Windows screensaver, which is a program",
    ".pif": "a Windows shortcut to a program",
    ".msi": "a Windows installer",
    ".dll": "a Windows library",
    ".cpl": "a Windows control panel item, which is a program",
    ".bat": "a Windows script",
    ".cmd": "a Windows script",
    ".ps1": "a PowerShell script",
    ".vbs": "a Visual Basic script",
    ".vbe": "a Visual Basic script",
    ".js": "a script Windows runs when opened",
    ".jse": "a script Windows runs when opened",
    ".wsf": "a Windows script",
    ".hta": "a web page Windows runs as a program",
    ".jar": "a Java program",
    ".sh": "a Linux shell script",
    ".py": "a Python script",
    ".pl": "a Perl script",
    ".appimage": "a Linux program",
    ".run": "a Linux installer",
    ".elf": "a Linux program",
    ".apk": "an Android app",
    ".docm": "a Word document with macros",
    ".dotm": "a Word template with macros",
    ".xlsm": "an Excel workbook with macros",
    ".xltm": "an Excel template with macros",
    ".pptm": "a PowerPoint file with macros",
    ".html": "a web page, which can run scripts",
    ".htm": "a web page, which can run scripts",
    ".svg": "an image that can carry scripts",
    ".iso": "a disk image, which Windows opens like a drive",
    ".img": "a disk image, which Windows opens like a drive",
    ".lnk": "a Windows shortcut, which can run any command",
    ".desktop": "a Linux launcher, which can run any command",
}
_AUTORUN = {"autorun.inf", ".autorun", "autorun.sh", "autorun"}
_AUTORUN_SUFFIXES = {".lnk", ".desktop"}
# What a disguised file pretends to be.
_LOOKS_HARMLESS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".txt", ".mp3", ".mp4", ".avi", ".mov", ".zip", ".odt", ".csv",
}  # fmt: skip
# Right-to-left and other direction controls make "gpj.exe" display as "exe.jpg".
_BIDI = re.compile("[‪-‮⁦-⁩‎‏؜]")
_PADDED = re.compile(r"\.[A-Za-z0-9]{2,5}\s{3,}\.[A-Za-z0-9]{2,5}$")
_MAGIC = {
    b"MZ": "a Windows program",
    b"\x7fELF": "a Linux program",
    b"#!": "a script",
}
# Hidden files every Mac or Windows machine makes. They're normal, so not worth a finding.
_SYSTEM_NAMES = {
    "system volume information", "$recycle.bin", "recycler", ".trashes", ".spotlight-v100",
    ".fseventsd", ".ds_store", ".temporaryitems", ".trash-1000", "desktop.ini", "thumbs.db",
}  # fmt: skip
_OWNER_PATHS = re.compile(
    r"(?:^|/)(?:users|home|documents and settings)/([^/]{2,40})(?:/|$)", re.IGNORECASE
)
_NOT_PEOPLE = {"public", "default", "all users", "default user", "shared", "guest"}
_DOCUMENTS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".pdf"}
_ZIPS = {".zip", ".jar", ".apk"}
_AUTHOR_XML = re.compile(
    rb"<(?:dc:creator|cp:lastModifiedBy|meta:initial-creator)>([^<]{1,80})</", re.IGNORECASE
)
_PDF_AUTHOR = re.compile(rb"/Author\s*\(([^)]{1,80})\)")


@dataclass(frozen=True)
class Partition:
    start: int  # In sectors of 512 bytes.
    length: int
    kind: str


@dataclass(frozen=True)
class Entry:
    """One file or folder found on the stick."""

    path: str
    size: int = 0
    is_dir: bool = False
    deleted: bool = False
    hidden: bool = False
    head: bytes = b""
    authors: tuple[str, ...] = ()
    members: tuple[str, ...] = ()  # Names inside it, if it's an archive.


@dataclass
class Volume:
    """What was read from one partition."""

    offset: int
    kind: str = ""
    label: str = ""
    entries: list[Entry] = field(default_factory=list)
    problem: str = ""
    end: int = 0  # Where the filesystem ends, in bytes from the start of the image.


@dataclass(frozen=True)
class Hit:
    """A finding before it has a severity: rule, subject, title, and Saw, Means and Do."""

    rule: str
    subject: str
    title: str
    detail: str


# ---------------------------------------------------------------------------------------------
# Recipe output, parsed and validated. Numbers from it may go into commands; text never does.


_MMLS_ROW = re.compile(r"^\s*\d{3}:\s+(\d{3}:\d{3})\s+(\d{1,15})\s+(\d{1,15})\s+(\d{1,15})\s+(.*)$")


def offsets_from_mmls(text: str) -> list[int]:
    """Where each partition starts, from `mmls` output. Only plain numbers in range get through.

    No partition table, as on many sticks, means one filesystem at the start: offset 0.
    """
    found: list[int] = []
    for line in text.splitlines():
        match = _MMLS_ROW.match(line)
        if not match:
            continue
        start = int(match[2])
        if 0 <= start < MAX_OFFSET and start not in found:
            found.append(start)
        if len(found) >= MAX_PARTITIONS:
            break
    return found or [0]


def offsets_file(offsets: list[int]) -> bytes:
    """The validated offsets, one per line, for the other recipes to read from /context."""
    return "".join(
        f"{int(offset)}\n" for offset in offsets if 0 <= int(offset) < MAX_OFFSET
    ).encode()


_FLS_SECTION = re.compile(r"^== offset (\d{1,15}) ==$")
_FLS_ROW = re.compile(r"^([-a-zA-Z])/([-a-zA-Z])\s+(\*\s+)?([\d-]+)(?:\(realloc\))?:\t(.*)$")
_FLS_SPECIAL = re.compile(r"^\$(?:MBR|FAT\d|OrphanFiles)$|\(Volume Label Entry\)$")


def entries_from_fls(text: str) -> dict[int, list[Entry]]:
    """`fls -r -p` output, by partition offset. Files it marks with * are deleted."""
    found: dict[int, list[Entry]] = {}
    offset = 0
    for line in text.splitlines():
        section = _FLS_SECTION.match(line.strip())
        if section:
            offset = int(section[1])
            continue
        match = _FLS_ROW.match(line)
        if not match or _FLS_SPECIAL.search(match[5]):
            continue
        entries = found.setdefault(offset, [])
        if len(entries) < MAX_ENTRIES:
            name = match[5]
            hidden = any(part.startswith(".") for part in name.split("/"))
            entries.append(Entry(name, 0, match[1] == "d", bool(match[3]), hidden))
    return found


# ---------------------------------------------------------------------------------------------
# Partition tables, read directly.


def _read(handle, offset: int, size: int) -> bytes:
    if offset < 0 or size <= 0:
        return b""
    handle.seek(offset)
    return handle.read(size)


def _looks_like_fat_boot(sector: bytes) -> bool:
    return len(sector) >= 512 and sector[0] in (0xEB, 0xE9) and (
        sector[0x36:0x39] == b"FAT" or sector[0x52:0x57] == b"FAT32" or sector[3:11] == b"EXFAT   "
        or sector[3:7] == b"NTFS"
    )  # fmt: skip


def partitions(handle, size: int) -> tuple[str, list[Partition]]:
    """The partition table's kind ("mbr", "gpt" or "none") and its partitions."""
    first = _read(handle, 0, SECTOR)
    if len(first) < SECTOR or first[510:512] != b"\x55\xaa" or _looks_like_fat_boot(first):
        return "none", []
    if _read(handle, SECTOR, 8) == b"EFI PART":
        return "gpt", _gpt(handle, size)
    found: list[Partition] = []
    for index in range(4):
        entry = first[446 + 16 * index : 462 + 16 * index]
        kind, start, length = entry[4], *struct.unpack_from("<II", entry, 8)
        if kind == 0 or length == 0:
            continue
        if kind in (0x05, 0x0F, 0x85):
            found += _extended(handle, start)
        else:
            found.append(Partition(start, length, f"type 0x{kind:02x}"))
    return "mbr", found[:MAX_PARTITIONS]


def _extended(handle, base: int) -> list[Partition]:
    found: list[Partition] = []
    seen: set[int] = set()
    current = base
    while len(found) < MAX_PARTITIONS and current not in seen:
        seen.add(current)
        sector = _read(handle, current * SECTOR, SECTOR)
        if len(sector) < SECTOR or sector[510:512] != b"\x55\xaa":
            break
        kind, start, length = sector[450], *struct.unpack_from("<II", sector, 454)
        if kind and length:
            found.append(Partition(current + start, length, f"type 0x{kind:02x}"))
        next_start = struct.unpack_from("<I", sector, 470)[0]
        if not next_start:
            break
        current = base + next_start
    return found


def _gpt(handle, size: int) -> list[Partition]:
    header = _read(handle, SECTOR, 92)
    if len(header) < 92:
        return []
    table, count, entry_size = struct.unpack_from("<QII", header, 72)
    if not 128 <= entry_size <= 1024 or table * SECTOR >= size:
        return []
    raw = _read(handle, table * SECTOR, min(count, 256) * entry_size)
    found: list[Partition] = []
    for index in range(len(raw) // entry_size):
        entry = raw[index * entry_size : (index + 1) * entry_size]
        first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
        if entry[:16] == bytes(16) or last_lba < first_lba:
            continue
        found.append(Partition(first_lba, last_lba - first_lba + 1, "GPT"))
        if len(found) >= MAX_PARTITIONS:
            break
    return found


# ---------------------------------------------------------------------------------------------
# FAT12, FAT16 and FAT32, read directly with caps on every loop.


class FatError(Exception):
    """This isn't a FAT filesystem Athena can read."""


class Fat:
    def __init__(self, handle, start: int, limit: int) -> None:
        self.handle = handle
        self.base = start
        boot = _read(handle, start, SECTOR)
        if len(boot) < SECTOR or boot[510:512] != b"\x55\xaa":
            raise FatError("no boot sector")
        self.sector, self.per_cluster, reserved, fats, roots, total16 = struct.unpack_from(
            "<HBHBHH", boot, 11
        )
        fat16_size = struct.unpack_from("<H", boot, 22)[0]
        total32 = struct.unpack_from("<I", boot, 32)[0]
        valid = self.sector in (512, 1024, 2048, 4096) and self.per_cluster in (
            1,
            2,
            4,
            8,
            16,
            32,
            64,
            128,
        )
        if not valid or not reserved or not fats or fats > 4:
            raise FatError("not FAT")
        fat_sectors = fat16_size or struct.unpack_from("<I", boot, 36)[0]
        total = total16 or total32
        root_sectors = (roots * 32 + self.sector - 1) // self.sector
        self.fat_start = start + reserved * self.sector
        self.root_start = self.fat_start + fats * fat_sectors * self.sector
        self.data_start = self.root_start + root_sectors * self.sector
        data_sectors = total - reserved - fats * fat_sectors - root_sectors
        if fat_sectors == 0 or data_sectors <= 0:
            raise FatError("not FAT")
        self.clusters = data_sectors // self.per_cluster
        self.end = start + total * self.sector
        if self.clusters < 4085:
            self.kind = "FAT12"
        elif self.clusters < 65525:
            self.kind = "FAT16"
        else:
            self.kind = "FAT32"
        self.roots = roots
        self.root_cluster = struct.unpack_from("<I", boot, 44)[0] if self.kind == "FAT32" else 0
        label_at = 71 if self.kind == "FAT32" else 43
        self.label = boot[label_at : label_at + 11].decode("latin-1").strip()
        fat_bytes = fat_sectors * self.sector
        if fat_bytes > MAX_FAT_BYTES or self.fat_start + fat_bytes > limit:
            raise FatError("the FAT is too large or cut off")
        self.fat = _read(handle, self.fat_start, fat_bytes)

    def next_cluster(self, cluster: int) -> int:
        if self.kind == "FAT12":
            at = cluster + cluster // 2
            if at + 2 > len(self.fat):
                return -1
            value = struct.unpack_from("<H", self.fat, at)[0]
            value = value >> 4 if cluster & 1 else value & 0xFFF
            return -1 if value >= 0xFF8 else value
        if self.kind == "FAT16":
            if cluster * 2 + 2 > len(self.fat):
                return -1
            value = struct.unpack_from("<H", self.fat, cluster * 2)[0]
            return -1 if value >= 0xFFF8 else value
        if cluster * 4 + 4 > len(self.fat):
            return -1
        value = struct.unpack_from("<I", self.fat, cluster * 4)[0] & 0x0FFFFFFF
        return -1 if value >= 0x0FFFFFF8 else value

    def chain(self, cluster: int, cap: int) -> Iterator[int]:
        """The clusters of a file, stopping at loops, bad numbers and `cap` bytes."""
        seen: set[int] = set()
        size = self.per_cluster * self.sector
        while 2 <= cluster < self.clusters + 2 and cluster not in seen and len(seen) * size < cap:
            seen.add(cluster)
            yield cluster
            cluster = self.next_cluster(cluster)

    def read_clusters(self, cluster: int, cap: int, follow: bool = True) -> bytes:
        size = self.per_cluster * self.sector
        if not follow:
            # A deleted file's chain is gone, so its clusters are read as if in a row.
            if not 2 <= cluster < self.clusters + 2:
                return b""
            return _read(self.handle, self.data_start + (cluster - 2) * size, cap)
        parts = [
            _read(self.handle, self.data_start + (each - 2) * size, size)
            for each in self.chain(cluster, cap)
        ]
        return b"".join(parts)[:cap]

    def root(self) -> bytes:
        if self.kind == "FAT32":
            return self.read_clusters(self.root_cluster, MAX_DIR_BYTES)
        return _read(self.handle, self.root_start, min(self.roots * 32, MAX_DIR_BYTES))


def _short_name(raw: bytes) -> str:
    """An 8.3 name. Windows marks all-lowercase parts with two flags in byte 12."""
    base = raw[:8].decode("cp437").rstrip()
    extension = raw[8:11].decode("cp437").rstrip()
    flags = raw[12] if len(raw) > 12 else 0
    base = base.lower() if flags & 0x08 else base
    extension = extension.lower() if flags & 0x10 else extension
    return f"{base}.{extension}" if extension else base


def _checksum(raw: bytes) -> int:
    total = 0
    for byte in raw[:11]:
        total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
    return total


def _long_name(parts: list[tuple[int, str]], entry: bytes, gone: bool) -> str:
    """The long name stored before a short entry, if its checksum shows it belongs there.

    A deleted entry's first byte is overwritten, so each possible first byte is tried.
    """
    sums = {checksum for checksum, _part in parts}
    if len(sums) != 1:
        return ""
    wanted = sums.pop()
    candidates = (bytes([byte]) + entry[1:11] for byte in range(256)) if gone else (entry,)
    if not any(_checksum(raw) == wanted for raw in candidates):
        return ""
    return "".join(part for _sum, part in reversed(parts)).split("\x00", 1)[0]


def _long_part(entry: bytes) -> str:
    chars = entry[1:11] + entry[14:26] + entry[28:32]
    return chars.decode("utf-16-le", "replace")


def _directory(fat: Fat, data: bytes, folder: str, depth: int, out: list[Entry], deleted: bool):
    """Every entry in one directory, then the folders inside it, including deleted entries."""
    long_parts: list[tuple[int, str]] = []
    folders: list[tuple[str, int, bool]] = []
    for at in range(0, len(data) - 31, 32):
        if len(out) >= MAX_ENTRIES:
            return
        entry = data[at : at + 32]
        first, attributes = entry[0], entry[11]
        if first == 0:
            break
        if attributes & 0x3F == 0x0F:
            long_parts.append((entry[13], _long_part(entry)))
            continue
        gone = first == 0xE5 or deleted
        raw = (b"_" + entry[1:]) if first == 0xE5 else entry
        long_name = _long_name(long_parts, entry, first == 0xE5) if long_parts else ""
        long_parts = []
        if attributes & 0x08:
            continue  # The volume label.
        name = long_name or _short_name(raw)
        if name in (".", "..") or not name.strip():
            continue
        path = f"{folder}{name}"
        cluster = struct.unpack_from("<H", entry, 26)[0]
        if fat.kind == "FAT32":
            cluster |= struct.unpack_from("<H", entry, 20)[0] << 16
        size = struct.unpack_from("<I", entry, 28)[0]
        hidden = bool(attributes & 0x02) or name.startswith(".")
        if attributes & 0x10:
            out.append(Entry(path, 0, True, gone, hidden))
            if depth < MAX_DEPTH:
                folders.append((path, cluster, gone))
            continue
        out.append(_file_entry(fat, path, cluster, size, gone, hidden))
    for path, cluster, gone in folders:
        sub = fat.read_clusters(cluster, MAX_DIR_BYTES, follow=not gone)
        _directory(fat, sub, f"{path}/", depth + 1, out, gone)


def _file_entry(fat: Fat, path: str, cluster: int, size: int, gone: bool, hidden: bool) -> Entry:
    suffix = Path(path).suffix.casefold()
    wanted = HEAD_BYTES
    if suffix in _DOCUMENTS or suffix in _ZIPS:
        wanted = MAX_DOCUMENT_BYTES
    content = fat.read_clusters(cluster, min(size, wanted), follow=not gone) if size else b""
    return Entry(
        path,
        size,
        False,
        gone,
        hidden,
        content[:HEAD_BYTES],
        _authors(suffix, content) if size <= MAX_DOCUMENT_BYTES else (),
        _members(suffix, content) if size <= MAX_DOCUMENT_BYTES else (),
    )


def _authors(suffix: str, content: bytes) -> tuple[str, ...]:
    """Author names written inside a document, read in memory."""
    found: list[bytes] = []
    if suffix == ".pdf":
        found = _PDF_AUTHOR.findall(content[:MAX_DOCUMENT_BYTES])
    elif suffix in _DOCUMENTS:
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                for name in ("docProps/core.xml", "meta.xml"):
                    try:
                        info = archive.getinfo(name)
                    except KeyError:
                        continue
                    if info.file_size <= 256 * 1024:
                        found += _AUTHOR_XML.findall(archive.read(info))
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError):
            return ()
    names = {value.decode("utf-8", "replace").strip() for value in found}
    return tuple(sorted(name for name in names if name))


def _members(suffix: str, content: bytes) -> tuple[str, ...]:
    """The names inside a zip file, read in memory. Nothing is extracted."""
    if suffix not in _ZIPS or not content.startswith(b"PK"):
        return ()
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            return tuple(info.filename for info in archive.infolist()[:MAX_ZIP_MEMBERS])
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError):
        return ()


def read_volume(handle, offset: int, size: int) -> Volume:
    """Read one filesystem starting `offset` sectors in. Only FAT is read here."""
    volume = Volume(offset)
    try:
        fat = Fat(handle, offset * SECTOR, size)
    except FatError as exc:
        first = _read(handle, offset * SECTOR, SECTOR)
        if first[3:11] == b"EXFAT   ":
            volume.kind = "exFAT"
        elif first[3:7] == b"NTFS":
            volume.kind = "NTFS"
        volume.problem = str(exc)
        return volume
    volume.kind, volume.label, volume.end = fat.kind, fat.label, fat.end
    _directory(fat, fat.root(), "", 0, volume.entries, False)
    return volume


# ---------------------------------------------------------------------------------------------
# Judging entries. Pure: entries in, hits out.


def _show(name: str) -> str:
    """A name as it's safe to show: direction controls made visible, so nothing can hide."""
    return _BIDI.sub(lambda m: f"<U+{ord(m[0]):04X}>", name).replace("\t", " ")


def _listed(paths: list[str]) -> str:
    shown = [f"  {_show(path)}" for path in paths[:MAX_LISTED]]
    if len(paths) > MAX_LISTED:
        shown.append(f"  and {len(paths) - MAX_LISTED} more")
    return "\n".join(shown)


def _magic(head: bytes) -> str:
    return next((what for magic, what in _MAGIC.items() if head.startswith(magic)), "")


def _runnable(entry: Entry) -> str:
    suffix = Path(entry.path).suffix.casefold()
    return _EXECUTABLE.get(suffix, "") or _magic(entry.head)


def _disguise(name: str, head: bytes) -> str:
    """Why a name looks like a trick, or an empty string."""
    base = name.rsplit("/", 1)[-1]
    if _BIDI.search(base):
        return "Its name has a hidden character that reverses how the text after it is shown."
    suffixes = [suffix.casefold() for suffix in Path(base.strip()).suffixes]
    last = suffixes[-1] if suffixes else ""
    if len(suffixes) >= 2 and suffixes[-2] in _LOOKS_HARMLESS and last in _EXECUTABLE:
        return f"It ends in {suffixes[-2]}{last}, so it looks like a {suffixes[-2][1:]} file but is {_EXECUTABLE[last]}."  # noqa: E501
    if _PADDED.search(base):
        return "Its name has a run of spaces before its real ending, to push it out of view."
    real = _magic(head)
    if real and last in _LOOKS_HARMLESS:
        return f"Its name ends in {last}, but its first bytes say it's {real}."
    return ""


def judge(volumes: list[Volume]) -> list[Hit]:
    """Hits for everything read from a stick's filesystems."""
    hits: list[Hit] = []
    entries = [(volume, entry) for volume in volumes for entry in volume.entries]
    autorun = [
        entry.path
        for _volume, entry in entries
        if "/" not in entry.path
        and not entry.deleted
        and (
            entry.path.casefold() in _AUTORUN
            or Path(entry.path).suffix.casefold() in _AUTORUN_SUFFIXES
        )
    ]
    if autorun:
        hits.append(
            Hit(
                "recon.image.autorun",
                "autorun",
                "This stick tries to start something when it's opened",
                "Saw: at the top of the stick, "
                f"{_count(len(autorun), 'file')} made to run or be clicked first:\n"
                f"{_listed(autorun)}\n"
                "Means: autorun.inf asks Windows to start a program. A .lnk or .desktop file "
                "looks like a folder or document but runs a command when clicked. Sticks left "
                "to be found often use these.\n"
                "Do: don't open these on any computer. The recipe listings below show "
                "them without opening anything.",
            )
        )
    disguised = []
    for _volume, entry in entries:
        why = _disguise(entry.path, entry.head)
        if why and not entry.is_dir:
            disguised.append(f"{entry.path}: {why}")
        for member in entry.members:
            why = _disguise(member, b"")
            if why:
                disguised.append(f"{entry.path}, inside it {member}: {why}")
    if disguised:
        hits.append(
            Hit(
                "recon.image.disguised",
                "disguised",
                "Some files pretend to be something else",
                f"Saw: {_count(len(disguised), 'file')} with a name made to mislead:\n"
                f"{_listed(disguised)}\n"
                "Means: this is a trick to make a program look like a photo or document, so "
                "someone opens it. Nobody names a real photo like this by accident.\n"
                "Do: don't open them. Treat the whole stick as made to attack whoever "
                "plugs it in.",
            )
        )
    runnable = [
        f"{entry.path} ({what})"
        for _volume, entry in entries
        if not entry.is_dir and (what := _runnable(entry))
    ]
    runnable += [
        f"{entry.path}, inside it {member} ({what})"
        for _volume, entry in entries
        for member in entry.members
        if (what := _EXECUTABLE.get(Path(member).suffix.casefold(), ""))
    ]
    if runnable:
        hits.append(
            Hit(
                "recon.image.executables",
                "executables",
                f"{_count(len(runnable), 'file')} that could run when opened",
                f"Saw:\n{_listed(runnable)}\n"
                "Means: these are programs, scripts, documents with macros, or web pages. "
                "Opening one can run code as you. Plenty of real sticks carry programs, but on "
                "a stick you found they're where an attack would be.\n"
                "Do: never open them on your computer. To look inside one safely, pull it out "
                "with --extract and read it in the sandbox.",
            )
        )
    deleted = [entry.path for _volume, entry in entries if entry.deleted]
    hidden = [
        entry.path
        for _volume, entry in entries
        if entry.hidden
        and not entry.deleted
        and not any(part.casefold() in _SYSTEM_NAMES for part in entry.path.split("/"))
        and not entry.path.rsplit("/", 1)[-1].startswith("._")
    ]
    if deleted or hidden:
        parts = []
        if hidden:
            parts.append(f"{_count(len(hidden), 'hidden file')}:\n{_listed(hidden)}")
        if deleted:
            parts.append(f"{_count(len(deleted), 'deleted file')}:\n{_listed(deleted)}")
        hits.append(
            Hit(
                "recon.image.hidden_or_deleted",
                "hidden_or_deleted",
                "Hidden or deleted files",
                "Saw: " + "\n".join(parts) + "\n"
                "Means: hidden files don't show in a file manager. Deleted ones are gone from "
                "view but often still readable. Either may hold the owner's details, or the "
                "real payload.\n"
                "Do: pull them out with --extract to read them in the sandbox. A deleted "
                "file's first letter is lost, so it shows as _.",
            )
        )
    owners: list[str] = []
    for volume in volumes:
        if volume.label and volume.label.upper() not in ("NO NAME", ""):
            owners.append(f"The filesystem's label: {volume.label}")
    named: set[str] = set()
    for _volume, entry in entries:
        match = _OWNER_PATHS.search(entry.path)
        if match and match[1].casefold() not in _NOT_PEOPLE | named:
            named.add(match[1].casefold())
            folder = entry.path[: match.end(1)]
            owners.append(f"A name in a folder path: {match[1]} ({folder})")
        for author in entry.authors:
            owners.append(f"An author written in {entry.path}: {author}")
    owners = list(dict.fromkeys(owners))
    if owners:
        hits.append(
            Hit(
                "recon.image.owner_clues",
                "owner_clues",
                "Clues to who owned this stick",
                f"Saw:\n{_listed(owners)}\n"
                "Means: names left in labels, folders and documents. They may be the real "
                "owner, or put there to look trustworthy.\n"
                "Do: nothing needs doing. Athena shows these and doesn't keep them anywhere.",
            )
        )
    return hits


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


# ---------------------------------------------------------------------------------------------
# The sandboxed worker.


def scan(path: str, cancel=None) -> Iterator[FileFinding]:
    """Read an image and yield its findings. This runs in the sandboxed worker."""
    file = Path(path)
    size = file.stat().st_size
    with open(file, "rb") as handle:
        kind, table = partitions(handle, size)
        starts = [part.start for part in table] or [0]
        volumes: list[Volume] = []
        for start in starts[:MAX_PARTITIONS]:
            if cancel is not None and cancel.is_set():
                return
            volumes.append(read_volume(handle, start, size))
        # Where the stick's last structure ends: its last partition, or a bare filesystem.
        end = max((part.start + part.length) * SECTOR for part in table) if table else 0
        end = end or volumes[0].end
        spare = _spare(handle, end, size) if end else 0
    if table:
        listed = "\n".join(
            f"  starts at sector {part.start}, {part.length * SECTOR:,} bytes, {part.kind}"
            for part in table
        )
        yield FileFinding(
            "partitions",
            "summary",
            CATEGORY,
            f"{_count(len(table), 'partition')} ({kind.upper()})",
            f"Saw: a partition table with:\n{listed}\nMeans: each is read on its own below.\n"
            "Do: nothing. This is what the Partition table recipe shows too.",
            rule="recon.image.partitions",
        )
    for volume in volumes:
        if volume.problem:
            yield FileFinding(
                f"offset:{volume.offset}",
                "summary",
                CATEGORY,
                f"Not read in Python: {volume.kind or 'an unknown filesystem'}",
                f"Saw: the filesystem at sector {volume.offset} isn't FAT "
                f"({volume.problem}).\nMeans: Athena's own reader only knows FAT, so the "
                "Files recipe's listing is used for it instead.\n"
                "Do: install Sleuth Kit if it isn't. To install it, "
                f"{distro.install_hint('sleuthkit')}.",
                rule=META_UNREAD,
            )
        else:
            yield FileFinding(
                f"offset:{volume.offset}",
                "summary",
                CATEGORY,
                f"Read a {volume.kind} filesystem at sector {volume.offset}",
                f"Saw: a {volume.kind} filesystem at sector {volume.offset}, with "
                f"{len(volume.entries)} files and folders"
                f"{', including deleted ones' if any(e.deleted for e in volume.entries) else ''}"
                ".\nMeans: Athena read its folders directly, as data, without mounting it.\n"
                "Do: nothing. The other findings say what's on it.",
                rule=META_READ,
            )
    for hit in judge(volumes):
        yield FileFinding(hit.subject, "clue", CATEGORY, hit.title, hit.detail, rule=hit.rule)
    if spare:
        yield FileFinding(
            f"spare_space:{end}",
            "clue",
            CATEGORY,
            "Data after the end of the last partition",
            f"Saw: {spare:,} bytes that aren't zero after byte {end:,}, where the last "
            "partition or filesystem ends.\nMeans: nothing on the stick uses that space, so a "
            "file manager never shows it. Data there was put there on purpose, or left from "
            "an older layout.\nDo: look at it with a hex viewer, which only reads the image. "
            "The command is below.",
            rule="recon.image.spare_space",
        )


def _spare(handle, end: int, size: int) -> int:
    """How many bytes after `end` aren't zero, reading at most MAX_SPARE_SCAN of them."""
    if end <= 0 or end >= size:
        return 0
    handle.seek(end)
    left = min(size - end, MAX_SPARE_SCAN)
    count = 0
    while left > 0:
        chunk = handle.read(min(left, 1024 * 1024))
        if not chunk:
            break
        count += len(chunk) - chunk.count(0)
        left -= len(chunk)
    return count
