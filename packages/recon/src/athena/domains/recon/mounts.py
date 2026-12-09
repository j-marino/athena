"""Whether a USB disk's partitions are mounted, and where, from the kernel's own mount list.

Only files are read: `/proc/self/mountinfo`, or `/proc/mounts` if that can't be read, and each
partition's `dev` number in sysfs. Nothing is run and nothing is mounted or unmounted.

A mount point can hold text the stick chose, since desktops name the folder after the stick's
label. So it's treated as untrusted: unescaped, cleaned with `sanitize` and cut short, and never
put into a command. Commands name the partition instead, from a checked kernel name.
"""

import re
from pathlib import Path

from athena.core.sanitize import sanitize

PROC_ROOT = Path("/proc")
SYS_ROOT = Path("/sys")
MAX_BYTES = 1024 * 1024
MAX_POINT = 200
MAX_PER_PART = 8
# A block device's kernel name, like sda or sda1. Only these reach a command.
PART = re.compile(r"^sd[a-z]{1,3}[0-9]{0,3}$")
_DEV = re.compile(r"^[0-9]{1,4}:[0-9]{1,7}$")
_ESCAPE = re.compile(r"\\([0-7]{3})")


def _unescape(text: str) -> str:
    """The kernel writes a space in a path as \\040, a tab as \\011, and so on."""
    return _ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), text)


def _clean(point: str) -> str:
    return " ".join(sanitize(_unescape(point)).split())[:MAX_POINT]


def _read(path: Path) -> str | None:
    try:
        with open(path, "rb") as handle:
            return handle.read(MAX_BYTES).decode("utf-8", "replace")
    except OSError:
        return None


def table(proc_root: Path = PROC_ROOT) -> dict:
    """Every mount, keyed by device number and by source. `read` is False if neither file was."""
    by_number: dict[str, list[str]] = {}
    by_source: dict[str, list[str]] = {}
    text = _read(proc_root / "self" / "mountinfo")
    if text is not None:
        for line in text.splitlines():
            # ID PARENT MAJOR:MINOR ROOT POINT OPTIONS [OPTIONAL...] - TYPE SOURCE SUPER
            before, _, after = line.partition(" - ")
            fields, tail = before.split(), after.split()
            if len(fields) < 5:
                continue
            by_number.setdefault(fields[2], []).append(_clean(fields[4]))
            if len(tail) >= 2:
                by_source.setdefault(_unescape(tail[1]), []).append(_clean(fields[4]))
        return {"read": True, "from": "mountinfo", "number": by_number, "source": by_source}
    text = _read(proc_root / "mounts")
    if text is None:
        return {"read": False, "from": "", "number": {}, "source": {}}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            by_source.setdefault(_unescape(fields[0]), []).append(_clean(fields[1]))
    return {"read": True, "from": "mounts", "number": {}, "source": by_source}


def _number(sys_root: Path, name: str) -> str:
    try:
        value = (sys_root / "class" / "block" / name / "dev").read_text().strip()
    except OSError:
        return ""
    return value if _DEV.fullmatch(value) else ""


def _partitions(sys_root: Path, disk: str) -> list[str]:
    try:
        entries = sorted(entry.name for entry in (sys_root / "class" / "block" / disk).iterdir())
    except OSError:
        return []
    return [name for name in entries if name.startswith(disk) and PART.fullmatch(name)]


def disk(name: str, mounts: dict, sys_root: Path = SYS_ROOT) -> dict:
    """Where a disk and each of its partitions are mounted: {"sda1": ["/run/media/..."], ...}.

    Only names that pass `PART` are looked at. Returns `{"read": False}` if the mount list
    couldn't be read, so "not mounted" is never said without having checked.
    """
    if not PART.fullmatch(name) or not mounts.get("read"):
        return {"read": False, "parts": {}}
    parts = {}
    for part in [name, *_partitions(sys_root, name)]:
        number = _number(sys_root, part)
        points = list(mounts["number"].get(number, [])) if number else []
        for point in mounts["source"].get(f"/dev/{part}", []):
            if point not in points:
                points.append(point)
        parts[part] = points[:MAX_PER_PART]
    return {"read": True, "parts": parts}


def mounted(info: dict) -> dict[str, list[str]]:
    """Only the parts that are mounted somewhere."""
    return {part: points for part, points in info.get("parts", {}).items() if points}


def text(info: dict) -> str:
    """A plain sentence: which parts are mounted and where, or that none are."""
    if not info.get("read"):
        return "Athena couldn't read whether it's mounted"
    found = mounted(info)
    if not found:
        count = len(info.get("parts", {}))
        return "nothing on it is mounted" if count else "it isn't mounted"
    return "; ".join(f"{part} is mounted at {', '.join(points)}" for part, points in found.items())
