"""Reading `tailscale status --json`, and keeping only your own machines.

Nodes other people share with you are dropped, and so is everything Athena doesn't need: public
addresses, LAN addresses, users, keys and traffic counts never leave this file.
"""

import json
import re

NODE_ID = re.compile(r"[A-Za-z0-9]{4,40}")
MAX_NODES = 256
# What `solo` means, when there's no tailnet to show.
SOLO = {
    "missing_program": "Tailscale isn't installed",
    "not_running": "Tailscale isn't connected",
    "unreadable": "Tailscale's answer couldn't be read",
}


def _load(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _name(raw: dict) -> str:
    """The name Tailscale gave it, without the tailnet's own name."""
    name = str(raw.get("DNSName") or "").split(".")[0] or str(raw.get("HostName") or "")
    return name[:63] or "unnamed"


def _raw_nodes(data: dict, enrolled: set[str]) -> list[tuple[dict, bool]]:
    """Each node that's yours or enrolled, and whether it's this machine."""
    own = data.get("Self")
    if not isinstance(own, dict) or not NODE_ID.fullmatch(str(own.get("ID"))):
        return []
    found = [(own, True)]
    peers = data.get("Peer")
    for peer in list(peers.values())[:MAX_NODES] if isinstance(peers, dict) else []:
        if not isinstance(peer, dict) or not NODE_ID.fullmatch(str(peer.get("ID"))):
            continue
        mine = (
            peer.get("UserID") is not None
            and peer.get("UserID") == own.get("UserID")
            and not peer.get("ShareeNode")
        )
        if mine or peer["ID"] in enrolled:
            found.append((peer, False))
    return found


def read(text: str, failure: str, enrolled: set[str]) -> dict:
    """The tailnet as plain values, or solo mode with why."""
    data = _load(text)
    if failure == "missing_program":
        reason = "missing_program"
    elif failure or (data and data.get("BackendState") != "Running"):
        reason = "not_running"
    elif not (nodes := _raw_nodes(data, enrolled)):
        reason = "unreadable"
    else:
        listed = [
            {
                "id": raw["ID"],
                "name": _name(raw),
                "os": str(raw.get("OS") or "unknown").lower()[:20],
                "online": raw.get("Online") is True,
                "self": is_self,
                "enrolled": is_self or raw["ID"] in enrolled,
            }
            for raw, is_self in nodes
        ]
        return {
            "mode": "tailnet",
            "reason": "",
            "nodes": sorted(listed, key=lambda node: (not node["self"], node["name"], node["id"])),
        }
    return {"mode": "solo", "reason": reason, "nodes": []}


def connection(text: str, node_id: str, enrolled: set[str]) -> dict | None:
    """A node's tailnet address and SSH host keys. Used once to connect, and never saved."""
    for raw, is_self in _raw_nodes(_load(text), enrolled):
        if raw["ID"] != node_id or is_self:
            continue
        addresses = [str(item) for item in raw.get("TailscaleIPs") or []]
        address = next((item for item in addresses if is_tailnet_address(item)), "")
        keys = [
            key.strip()
            for key in raw.get("sshHostKeys") or []
            if isinstance(key, str) and re.fullmatch(r"[a-z0-9@.-]+ [A-Za-z0-9+/=]+", key.strip())
        ]
        return {"address": address, "host_keys": keys} if address else None
    return None


def is_tailnet_address(address: str) -> bool:
    """An IPv4 address in 100.64.0.0/10, the range Tailscale gives out."""
    match = re.fullmatch(r"100\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", address)
    return bool(match) and 64 <= int(match[1]) <= 127 and all(int(n) < 256 for n in match.groups())


def node_for_host(text: str, host: str, enrolled: set[str]) -> str | None:
    """Which of your machines a host name or address in a Git remote means."""
    host = host.casefold().rstrip(".")
    for raw, _is_self in _raw_nodes(_load(text), enrolled):
        full = str(raw.get("DNSName") or "").casefold().rstrip(".")
        names = {full, full.split(".")[0], *(str(ip) for ip in raw.get("TailscaleIPs") or [])}
        if host and host in names:
            return raw["ID"]
    return None
