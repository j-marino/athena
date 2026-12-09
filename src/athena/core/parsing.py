"""Small pure parsers for system command output that more than one part reads.

The overview (Linux part) and recon both read `nmcli -t`, `ss` and `ip -j`, and domains can't
import each other, so the parsers they share live here. They're pure and standard library only,
so core still works with no parts installed. Rules that judge the results stay in each domain.
"""

import json
import re

# Addresses that only this machine can reach.
LOOPBACK = ("127.", "[::1]", "::1")
_NMCLI_SEPARATOR = re.compile(r"(?<!\\):")


def nmcli_fields(line: str) -> list[str]:
    """Split one line of `nmcli -t` output. A colon inside a value is escaped as `\\:`."""
    return _NMCLI_SEPARATOR.split(line)


def nmcli_unescape(value: str) -> str:
    """A value from `nmcli -t`, with its escaped colons put back."""
    return value.replace("\\:", ":")


def json_or(text: str, default):
    """Parsed JSON, like `ip -j` output, or `default` if it isn't JSON."""
    try:
        return json.loads(text)
    except ValueError:
        return default


def ss_listening(text: str, loopback: tuple[str, ...] = LOOPBACK) -> list[tuple[str, str, str]]:
    """Protocol, address and port of what listens beyond this machine, from `ss -H -tuln`."""
    found = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        address, _, port = fields[4].rpartition(":")
        if not address.startswith(loopback):
            found.append((fields[0], address, port))
    return sorted(set(found))


# One `ss` address: `127.0.0.53%lo:53`, `[::1]:631`, `*:1716` or `0.0.0.0:*`.
_SS_ADDRESS = re.compile(
    r"^(?:\[(?P<v6>[^\]]+)\]|(?P<host>[^\s\[\]%]*))(?:%(?P<dev>[^:\s]+))?:(?P<port>\*|\d{1,5})$"
)
_SS_PROCESS = re.compile(r'users:\(\("([^"\\]{1,64})"')
_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@\\-]{0,200}\.(?:service|scope|socket|mount)")
_SS_STATES = frozenset(
    "ESTAB LISTEN UNCONN SYN-SENT SYN-RECV FIN-WAIT-1 FIN-WAIT-2 TIME-WAIT CLOSE-WAIT LAST-ACK "
    "CLOSING CLOSED".split()
)


def ss_address(text: str) -> tuple[str, str, str] | None:
    """Host, interface and port of one `ss` address. `*` and `0.0.0.0` mean every address."""
    match = _SS_ADDRESS.match(text)
    if not match:
        return None
    host = match["v6"] if match["v6"] is not None else match["host"]
    return host, match["dev"] or "", match["port"]


def systemd_unit(cgroup: str) -> str:
    """The unit a socket's cgroup belongs to, like `valkey.service`, or "" if there's none.

    It's the first unit after the last slice, so a terminal tab's scope inside an app's scope
    names the app, and a user's own manager (`user@1000.service`) gives way to what's under it.
    """
    parts = cgroup.strip("/").split("/")
    last_slice = max((i for i, part in enumerate(parts) if part.endswith(".slice")), default=-1)
    for part in parts[last_slice + 1 :]:
        if _UNIT.fullmatch(part):
            return part
    return ""


def ss_sockets(text: str) -> list[dict]:
    """Every socket in `ss -H -tunae`, `-tunap` or `-tulne` output, as plain dicts.

    Each has `proto`, `state`, `local` and `peer` (host, interface, port), and what the extra
    columns said: `uid` (an int, or None when `ss` printed none, which `ss` does for root),
    `inode` (0 for a closing socket no program holds any more), `unit` from its cgroup, and
    `process` from `-p`. Lines that don't parse are skipped, since the output is read, not trusted.
    """
    found = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ("tcp", "udp") or fields[1] not in _SS_STATES:
            continue
        local, peer = ss_address(fields[4]), ss_address(fields[5])
        if local is None or peer is None:
            continue
        values = {}
        for item in fields[6:]:
            name, colon, value = item.partition(":")
            if colon and name in ("uid", "ino", "cgroup"):
                values[name] = value
        process = _SS_PROCESS.search(" ".join(fields[6:]))
        uid, inode = values.get("uid", ""), values.get("ino", "")
        found.append(
            {
                "proto": fields[0],
                "state": fields[1],
                "local": local,
                "peer": peer,
                "uid": int(uid) if uid.isdecimal() else None,
                "inode": int(inode) if inode.isdecimal() else None,
                "unit": systemd_unit(values.get("cgroup", "")),
                "process": process[1] if process else "",
            }
        )
    return found


def every_address(host: str) -> bool:
    """Whether a listening address means "on every address", rather than one."""
    return host in ("*", "0.0.0.0", "::", "")
