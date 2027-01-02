"""Red Hat's dnf 4 (RHEL 8 and 9, and Fedora before dnf5): dnf's questions, from dnf 4's own cache.

Only the cache folder and the advisory list differ from dnf 5, so the rest is dnf's.
"""

import re
from pathlib import Path

from athena.contract import Check, Finding
from athena.domains.system.backends import dnf
from athena.domains.system.backends.dnf import EVERYTHING  # the same questions as dnf 5

CACHE_DIR = Path("/var/cache/dnf")
_ADVISORY = re.compile(r"^(?P<id>\S+)\s+(?P<kind>\S+)/Sec\.\s+\S+")


def parse_advisories(text: str) -> dict[str, set[str]]:
    """Advisories by severity, from `dnf updateinfo list --security`: `ID Severity/Sec. pkg`."""
    found: dict[str, set[str]] = {}
    for line in text.splitlines():
        match = _ADVISORY.match(line.strip())
        if match:
            found.setdefault(match["kind"], set()).add(match["id"])
    return found


def collect_sources(names: tuple[str, ...] = EVERYTHING) -> dict:
    return dnf.collect_sources(names, v4=True)


def cache_updated(folder: Path = CACHE_DIR) -> str:
    return dnf.cache_updated(folder)


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    return dnf.security(snapshot, parse_advisories)


def leftovers(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    return dnf.leftovers(snapshot)
