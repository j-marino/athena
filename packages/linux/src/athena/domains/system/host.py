"""Which system this is, so a report says what it describes.

It's read once per run, from files only, and stored in each snapshot. A saved snapshot is judged
from these fields alone, so it gives the same answer anywhere.
"""

import copy
import functools
import platform
from pathlib import Path

from athena.safety import probe

# Package tools Athena may read from. A report says which of them are really here.
PROGRAMS = (
    "apt-get",
    "dnf",
    "dnf5",
    "pacman",
    "zypper",
    "apk",
    "xbps-install",
    "emerge",
    "rpm-ostree",
)
# A running init keeps a state folder under /run, so a folder there means it's really running.
INITS = {"systemd": "/run/systemd/system", "openrc": "/run/openrc", "runit": "/run/runit"}
CONTAINER_MARKERS = (Path("/run/.containerenv"), Path("/.dockerenv"))
# bootc and rpm-ostree systems: packages are layered into the image, not installed.
IMAGE_MARKER = Path("/run/ostree-booted")


def _os_release() -> dict[str, str]:
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        name, separator, value = line.partition("=")
        if separator:
            fields[name] = value.strip().strip("\"'")
    return fields


def _wsl() -> bool:
    """WSL has its own kernel name, and its own binary format handler for Windows programs."""
    if Path("/proc/sys/fs/binfmt_misc/WSLInterop").exists():
        return True
    try:
        return "microsoft" in Path("/proc/sys/kernel/osrelease").read_text().lower()
    except OSError:
        return False


@functools.cache
def _facts() -> dict:
    fields = _os_release()
    init = next((name for name, folder in INITS.items() if Path(folder).is_dir()), "unknown")
    return {
        "os_id": fields.get("ID", "unknown"),
        "os_version": fields.get("VERSION_ID", ""),
        "os_like": fields.get("ID_LIKE", ""),
        "arch": platform.machine(),
        "init": init,
        "managers": [name for name in PROGRAMS if probe.system_program(name)],
        "container": any(marker.exists() for marker in CONTAINER_MARKERS),
        "wsl": _wsl(),
        "image_based": IMAGE_MARKER.exists(),
    }


def describe() -> dict:
    """The facts above. Read once per run; each call gets its own copy to change."""
    return copy.deepcopy(_facts())
