"""What one machine says about itself: a fixed list of numbers and short codes, and nothing else.

No user names, addresses, network names, device names or log text can be in one. Reading checks
every value again, because a check-in comes from another machine.
"""

import json
import math
import os
import platform
import re
from pathlib import Path

from athena.core import cpu, parsing
from athena.safety import probe

SCHEMA = "athena.fleet-projection/1"
MAX_BYTES = 4096
_CODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,39}")
_BIG = 2**53
# Every value a check-in may hold: a short code, a yes or no, or a number in a range.
FIELDS: dict[str, str | tuple[int, int]] = {
    "athena": "code",
    "os_id": "code",
    "os_version": "code",
    "kernel": "code",
    "arch": "code",
    "isa_level": (1, 4),
    "cpus": (1, 4096),
    "uptime_s": (0, _BIG),
    "load1": (0, 100_000),
    "mem_total_mb": (1, _BIG),
    "mem_available_mb": (0, _BIG),
    "swap_used_mb": (0, _BIG),
    "disk_root_pct": (0, 100),
    "failed_units": (0, 100_000),
    "restart_needed": "bool",
}


def _valid(kind, value) -> bool:
    if kind == "code":
        return isinstance(value, str) and bool(_CODE.fullmatch(value))
    if kind == "bool":
        return isinstance(value, bool)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return math.isfinite(value) and kind[0] <= value <= kind[1]


def build(node_id: str, now: int, values: dict) -> dict:
    """A check-in. A value that couldn't be read, or doesn't fit, is left out."""
    kept = {name: values[name] for name in FIELDS if _valid(FIELDS[name], values.get(name))}
    return {"schema": SCHEMA, "node_id": node_id, "published_at": int(now), **kept}


def render(projection: dict) -> bytes:
    return (json.dumps(projection, sort_keys=True, indent=1) + "\n").encode()


def parse(data: bytes, node_id: str, now: int) -> dict | None:
    """Another machine's check-in, or None if anything in it isn't what it should be."""
    if len(data) > MAX_BYTES:
        return None
    try:
        found = json.loads(data)
    except (ValueError, RecursionError):
        return None
    if not isinstance(found, dict) or found.get("schema") != SCHEMA:
        return None
    when = found.get("published_at")
    # A clock an hour ahead is a mistake or a trick: it would look fresh forever.
    if found.get("node_id") != node_id or type(when) is not int or not 0 < when <= now + 3600:
        return None
    extra = set(found) - set(FIELDS) - {"schema", "node_id", "published_at"}
    if extra or not all(_valid(FIELDS[name], found[name]) for name in FIELDS if name in found):
        return None
    return found


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as opened:
            return opened.read(64 * 1024)
    except OSError:
        return ""


def _first_number(text: str) -> float | None:
    try:
        return float(text.split()[0])
    except (IndexError, ValueError):
        return None


def _megabytes(meminfo: str, name: str) -> int | None:
    match = re.search(rf"^{name}:\s+(\d+) kB", meminfo, re.M)
    return int(match[1]) // 1024 if match else None


def _os_release() -> dict[str, str]:
    rows = (line.partition("=") for line in _read("/etc/os-release").splitlines())
    return {name: value.strip().strip("\"'") for name, _sep, value in rows}


def _disk_percent(path: str = "/") -> int | None:
    try:
        disk = os.statvfs(path)
    except OSError:
        return None
    used = disk.f_blocks - disk.f_bfree
    usable = used + disk.f_bavail
    return math.ceil(100 * used / usable) if usable else None


def _failed_units() -> int | None:
    result = probe.run(("systemctl", "--failed", "--output=json", "--no-pager"), 10)
    found = parsing.json_or(result.stdout, None) if result.ok else None
    return len(found) if isinstance(found, list) else None


def _restart_needed() -> bool | None:
    """Debian and Ubuntu leave a file when an update needs a restart. Others don't say."""
    if Path("/run/reboot-required").exists():
        return True
    return False if Path("/etc/debian_version").exists() else None


def collect(version: str) -> dict:
    """This machine's values, read from /proc and one allowlisted command."""
    release, meminfo = _os_release(), _read("/proc/meminfo")
    total, free = _megabytes(meminfo, "SwapTotal"), _megabytes(meminfo, "SwapFree")
    uptime = _first_number(_read("/proc/uptime"))
    return {
        "athena": version,
        "os_id": release.get("ID"),
        "os_version": release.get("VERSION_ID"),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "isa_level": cpu.isa_level(_read("/proc/cpuinfo")),
        "cpus": os.cpu_count(),
        "uptime_s": None if uptime is None else int(uptime),
        "load1": _first_number(_read("/proc/loadavg")),
        "mem_total_mb": _megabytes(meminfo, "MemTotal"),
        "mem_available_mb": _megabytes(meminfo, "MemAvailable"),
        "swap_used_mb": None if total is None or free is None else total - free,
        "disk_root_pct": _disk_percent(),
        "failed_units": _failed_units(),
        "restart_needed": _restart_needed(),
    }
