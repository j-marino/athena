"""The owner's Bluetooth memory: devices from past searches, kept only if they turned it on.

Off by default. `athena recon radio remember on` turns it on (a setting, `recon.bluetooth.remember`)
and `off` turns it off again. The owner asked for "Bluetooth devices that have been nearby for
more than one scan", which needs a list kept between searches, so decision 58's "never kept"
has this one opt-in exception (decision 64 in docs/recon-plan.md).

The file is `~/.local/share/athena/recon/bluetooth.json`, mode 0600 in a 0700 folder, written
whole to a temporary file and renamed, so a crash never leaves half of it. It holds, per device:
the addresses it used and their type, its name if it sent one, the owner's label, its kind and
maker, first and last seen, which searches it was in, and its strongest signal. Never where the
search happened: no Wi-Fi names, no network addresses, no location.

The grouping and reporting are pure, in `domains/recon/bluetooth.py`.
"""

import json
import os
from datetime import UTC, datetime
from pathlib import Path

from athena.core import settings
from athena.domains.recon import bluetooth

SETTING = "recon.bluetooth.remember"
MAX_BYTES = 4_000_000


def path() -> Path:
    return settings.data_dir() / "recon" / "bluetooth.json"


def enabled() -> bool:
    return settings.get(SETTING, False) is True


def set_enabled(on: bool) -> bool:
    """Turn remembering on or off. Returns whether the setting now reads as asked."""
    settings.set_value(SETTING, bool(on))
    return enabled() is bool(on)


def load() -> dict:
    """The memory, checked. A missing, unreadable or odd file reads as empty."""
    file = path()
    try:
        if file.stat().st_size > MAX_BYTES:
            return bluetooth.empty()
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return bluetooth.empty()
    return bluetooth.normalised(data)


def save(memory: dict) -> None:
    """Write the memory, readable by you only. Raises OSError if it can't be written."""
    file = path()
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(file.parent, 0o700)
    temp = file.with_name(f".{file.name}.tmp")
    temp.unlink(missing_ok=True)
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(bluetooth.normalised(memory), handle, indent=1)
    os.replace(temp, file)
    os.chmod(file, 0o600)


def now() -> str:
    """The time to the minute. That's enough to say "last seen", and keeps no more."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%MZ")


def remember(sightings: list[dict]) -> dict:
    """Add one search's sightings, save, and return the summary for the report.

    Each sighting's `index` is its place in the search's device list, so the list can show how
    many searches each device has been in.
    """
    memory, matched = bluetooth.record(load(), sightings, now())
    save(memory)
    summary = bluetooth.summary(memory)
    seen = {}
    for sighting, entry in zip(sightings, matched, strict=True):
        seen[sighting.get("index")] = {
            "seen": len(entry["seen_in"]),
            "label": entry["label"],
            "id": entry["id"],
        }
    summary["by_index"] = seen
    return summary


def add_to_result(found: dict) -> dict:
    """Take the addresses out of a search's result, and, if remembering is on, keep them.

    Whatever happens, `sightings` never reach the report. Each device in the list gets how many
    searches it was in, and the owner's label for it.
    """
    sightings = found.pop("sightings", None)
    if sightings is None or found.get("failure"):
        return found
    try:
        summary = remember(sightings)
    except OSError as exc:
        found["memory_error"] = f"{exc.strerror or 'it could not be written'}."
        return found
    for index, extra in summary.pop("by_index").items():
        if isinstance(index, int) and 0 <= index < len(found.get("devices", [])):
            found["devices"][index]["seen"] = extra["seen"]
            if extra["label"]:
                found["devices"][index]["label"] = extra["label"]
    found["memory"] = summary
    return found


def forget(wanted: str = "", everything: bool = False) -> int:
    """Forget one device (by id or address) or all of them. Returns how many were forgotten."""
    if everything:
        memory = load()
        count = len(memory["devices"])
        path().unlink(missing_ok=True)
        return count
    memory = load()
    device = bluetooth.find(memory, wanted)
    if device is None:
        return 0
    memory["devices"] = [d for d in memory["devices"] if d is not device]
    save(memory)
    return 1


def label(wanted: str, text: str) -> dict | None:
    """Name one of your own devices. Returns the device, or None if it isn't in the memory."""
    memory = load()
    device = bluetooth.find(memory, wanted)
    if device is None:
        return None
    device["label"] = " ".join(text.split())[: bluetooth.MAX_TEXT]
    save(memory)
    return device
