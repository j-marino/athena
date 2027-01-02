"""What a person lets agents do for a while: scan their network, apply small fixes, ask outside.

Only a person gives one, with their sudo password, which an agent doesn't have. It names one thing,
runs out after some uses or minutes, and an agent can spend it but never extend it. A use is counted
before the thing is done, so a crash never gives one back.

Like the crew's limits, these hold for what Athena does. An agent with a free shell could write this
file, or run another tool, so they aren't a wall against one that means harm.
"""

import fcntl
import ipaddress
import json
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from athena.core import settings

KINDS = {
    "scan": "scan one network range that's in your scope",
    "deep-scan": "scan one range and ask its smart devices what they are",
    "fix": "apply small fixes that can be undone and need no root",
    "outside": "contact the fixed internet hosts that `athena recon here --outside` names",
}
RANGED = ("scan", "deep-scan")
MOST_USES, MOST_MINUTES, MOST_BYTES = 20, 24 * 60, 64 * 1024


class GrantError(ValueError):
    """Why something isn't allowed, in words for whoever asked."""


def _file() -> Path:
    return settings.config_dir() / "grants.json"


@contextmanager
def _open() -> Iterator[dict]:
    """Every grant, saved when this ends without an error, with any other change held off."""
    path = _file()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "r+", encoding="utf-8") as opened:
        fcntl.flock(opened, fcntl.LOCK_EX)
        text = opened.read(MOST_BYTES)
        try:
            found = json.loads(text) if text.strip() else {}
            if not isinstance(found, dict):
                raise ValueError
        except ValueError as exc:
            # Never read as "allowed", and never written over.
            raise GrantError(f"Couldn't read what agents may do: {path}") from exc
        before = json.dumps(found)
        yield found
        if json.dumps(found) != before:
            opened.seek(0)
            opened.truncate()
            opened.write(json.dumps(found, indent=1) + "\n")


def checked(kind: str, target: str = "") -> str:
    """The grant's name, like "scan 192.168.1.0/24", or why there's no such grant."""
    if kind not in KINDS:
        raise GrantError(f"An agent can be allowed: {', '.join(KINDS)}.")
    if kind not in RANGED:
        if target:
            raise GrantError(f"{kind} takes no range.")
        return kind
    try:
        network = ipaddress.ip_network(target)
    except ValueError:
        raise GrantError("Name the range to scan, like 192.168.1.0/24.") from None
    if not (network.is_private or network.is_link_local):
        raise GrantError("Only a private range can be scanned.")
    return f"{kind} {network}"


def _left(row: object, now: float) -> tuple[int, int]:
    """Uses and seconds left. Anything odd in the file counts as none."""
    if not isinstance(row, dict):
        return 0, 0
    uses, until = row.get("uses"), row.get("until")
    if type(uses) is not int or type(until) is not int:
        return 0, 0
    if not 0 < uses <= MOST_USES or not now < until <= now + MOST_MINUTES * 60 + 60:
        return 0, 0
    return uses, int(until - now)


def limits(uses: int, minutes: int) -> None:
    if not 1 <= uses <= MOST_USES:
        raise GrantError(f"uses must be from 1 to {MOST_USES}.")
    if not 1 <= minutes <= MOST_MINUTES:
        raise GrantError(f"minutes must be from 1 to {MOST_MINUTES}.")


def give(kind: str, target: str, uses: int, minutes: int) -> str:
    """Save a grant, in place of any for the same thing. The caller has asked a person."""
    limits(uses, minutes)
    name = checked(kind, target)
    with _open() as found:
        found[name] = {"uses": uses, "until": int(time.time()) + minutes * 60}
    return name


def spend(kind: str, target: str = "") -> int:
    """Count one use, and return how many are left. Raises GrantError if it isn't allowed now."""
    name = checked(kind, target)
    with _open() as found:
        uses, _seconds = _left(found.get(name), time.time())
        if uses:
            found[name] = {**found[name], "uses": uses - 1}
    if not uses:
        raise GrantError(
            f"An agent may not do this now. A person can allow it: athena agent allow {name}"
        )
    return uses - 1


def end() -> int:
    """Take back every grant. Anyone may. A file that can't be read is emptied too."""
    try:
        with _open() as found:
            count = sum(1 for row in found.values() if _left(row, time.time())[0])
            found.clear()
        return count
    except GrantError:
        _file().unlink(missing_ok=True)
        return 0


def active() -> dict[str, tuple[int, int]]:
    """Each grant that still holds, with its uses and seconds left."""
    if not _file().is_file():
        return {}
    now = time.time()
    with _open() as found:
        rows = {str(name): _left(row, now) for name, row in found.items()}
    return {name: left for name, left in rows.items() if left[0]}
