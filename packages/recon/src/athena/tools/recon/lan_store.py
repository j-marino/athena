"""The two files network discovery keeps: the scope a person set, and the devices it remembers.

The scope is in ~/.config/athena/network-scope.json, like the web tool's scope. Only a person
adds to it, with `athena recon network scope add`. Nothing here adds a range by itself, and a
range is checked against this machine's own interfaces before it's saved.

The memory is in ~/.local/share/athena/recon/network.json, mode 0600, keyed by the scope's range
only. It holds, per device: hardware address, maker, names, kind, your label, first and last
seen, how many scans saw it, and its open ports as the last scan found them. Per range, it holds
what the last scan changed (`changes`: hardware addresses, ports and kinds, never addresses).
Never a Wi-Fi name, a router's hardware address as a network's identity, a location, or any
address. A range removed from the scope is forgotten with it.
"""

import json
import os
from datetime import UTC, datetime
from pathlib import Path

from athena.core import settings
from athena.domains.recon import network

SCOPE_SCHEMA = "athena.recon-network-scope/1"


def scope_file() -> Path:
    return settings.config_dir() / "network-scope.json"


def memory_file() -> Path:
    return settings.data_dir() / "recon" / "network.json"


def entries() -> list[dict]:
    """The ranges a person added, each with the interface it matched."""
    try:
        data = json.loads(scope_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    found = data.get("ranges", []) if isinstance(data, dict) else []
    kept = []
    for item in found if isinstance(found, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("range"), str):
            continue
        try:
            item_range = str(network.parse_range(item["range"]))
        except network.ScopeRefused:
            continue
        face = item.get("interface") if isinstance(item.get("interface"), str) else ""
        kept.append({"range": item_range, "interface": network.text(face, 32)})
    return kept


def ranges() -> list[str]:
    return [item["range"] for item in entries()]


def entry(value: str) -> dict | None:
    wanted = str(network.parse_range(value))
    return next((item for item in entries() if item["range"] == wanted), None)


def add(value: str, interface: str = "", local: dict | None = None) -> dict:
    """Check a range against this machine's networks, then save it. Raises ScopeRefused."""
    local = local if local is not None else network.local()
    if local.get("failure"):
        raise network.ScopeRefused(
            "Athena couldn't read this machine's network interfaces (ip -j addr), so it can't "
            "check the range is yours. Nothing was added."
        )
    item = network.check_range(value, local["interfaces"], interface)
    current = [e for e in entries() if e["range"] != item["range"]]
    _write(scope_file(), {"schema": SCOPE_SCHEMA, "ranges": [*current, item]}, private=False)
    return item


def remove(value: str) -> str:
    wanted = str(network.parse_range(value))
    current = entries()
    if wanted not in [e["range"] for e in current]:
        raise network.ScopeRefused(f"{wanted} isn't in your scope.")
    _write(
        scope_file(),
        {"schema": SCOPE_SCHEMA, "ranges": [e for e in current if e["range"] != wanted]},
        private=False,
    )
    if memory_file().exists():
        save_memory(load_memory())  # Loading keeps only ranges still in the scope.
    return wanted


def load_memory() -> dict:
    """What's remembered, for the ranges still in the scope only."""
    try:
        raw = json.loads(memory_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = None
    return network.checked_memory(raw, ranges())


def save_memory(memory: dict) -> None:
    """Writes only ranges in the scope, readable by you alone."""
    kept = network.checked_memory(memory, ranges())
    _write(memory_file(), kept, private=True)


def judge_and_remember(data: dict, scope: str):
    """Judge a scan against what earlier scans found, then remember it if it finished.

    A stopped scan is judged but not remembered. The CLI and the Recon page both call this, so
    a scan from either is kept the same way. Returns the findings and checks.
    """
    memory = load_memory()
    before = memory["ranges"].get(scope, {})
    data["known"] = before.get("devices", {})
    data["previous_scans"] = before.get("scans", 0)
    findings, checks = network.judge(data)
    if not data.get("stopped"):
        now = datetime.now(UTC).isoformat(timespec="seconds")
        found = network.devices(data)
        # A first scan has nothing to compare with, so it saves no changes.
        changes = network.compare(data["known"], found) if data["previous_scans"] else None
        save_memory(network.remember(memory, scope, found, now, changes))
    return findings, checks


def forget_all() -> bool:
    try:
        memory_file().unlink()
    except FileNotFoundError:
        return False
    return True


def _write(file: Path, data: dict, private: bool) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    if private:
        os.chmod(file.parent, 0o700)
    temp = file.with_name(f".{file.name}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    descriptor = os.open(temp, flags, 0o600 if private else 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=1, sort_keys=True))
    if private:
        os.chmod(temp, 0o600)
    os.replace(temp, file)
