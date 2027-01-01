"""Which system this is, so a report says what it describes."""

import platform
import shutil
from pathlib import Path


def describe() -> dict:
    fields: dict[str, str] = {}
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        name, separator, value = line.partition("=")
        if separator:
            fields[name] = value.strip().strip("\"'")
    return {
        "os_id": fields.get("ID", "unknown"),
        "os_version": fields.get("VERSION_ID", ""),
        "os_like": fields.get("ID_LIKE", ""),
        "arch": platform.machine(),
        "init": "systemd" if shutil.which("systemctl") else "unknown",
    }
