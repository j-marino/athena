"""Package health: updates, security fixes, leftovers and broken dependencies.

Everything comes from what's already downloaded, so nothing goes over the network. It says how old
that is. dnf and apt are understood. Other package managers are reported as not supported yet.
Which one applies comes from the snapshot's host, so a saved snapshot answers the same anywhere.
"""

from datetime import UTC, datetime

from athena import contract
from athena.contract import Check, Finding, Report
from athena.domains.system import backends
from athena.domains.system import host as system_host
from athena.domains.system.backends import MAX_LISTED, STALE_DAYS, apt, dnf

__all__ = ["MAX_LISTED", "STALE_DAYS"]
SNAPSHOT_SCHEMA = "athena.packages-snapshot/0"
DOMAIN = "system"
CACHE_DIR = dnf.CACHE_DIR
MAX_AT_ONCE = dnf.MAX_AT_ONCE
FAST = dnf.FAST
EVERYTHING = dnf.EVERYTHING
parse_advisories = dnf.parse_advisories
parse_upgrades = dnf.parse_upgrades


def _backend(host: dict):
    return apt if backends.name_for(host) == "apt" else dnf


def collect_sources(names: tuple[str, ...] = EVERYTHING, host: dict | None = None) -> dict:
    """Ask the package manager. `names` are dnf's questions, and apt gets its nearest ones."""
    if _backend(host or {}) is apt:
        return apt.collect_sources(fast=names == FAST)
    return dnf.collect_sources(names)


def cache_updated(host: dict | None = None) -> str:
    if _backend(host or {}) is apt:
        return apt.cache_updated()
    return dnf.cache_updated(CACHE_DIR)


def collect(deep: bool = False) -> dict:
    names = (*EVERYTHING, "check") if deep else EVERYTHING
    host = system_host.describe()
    return {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "packages",
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": host,
        "cache_updated": cache_updated(host),
        "sources": collect_sources(names, host),
    }


class BadSnapshot(ValueError):
    """A saved snapshot can't be used."""


def check_snapshot(data: object) -> dict:
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot("This isn't an Athena packages snapshot.")
    sources = data.get("sources")
    if not isinstance(sources, dict) or not isinstance(data.get("host"), dict):
        raise BadSnapshot("This snapshot is missing its data.")
    for source in sources.values():
        if not isinstance(source, dict) or not isinstance(source.get("stdout"), str):
            raise BadSnapshot("This snapshot has unreadable data.")
    return data


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    """Security fixes and ordinary updates, for the overview too."""
    return _backend(snapshot.get("host", {})).security(snapshot)


def leftovers(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    return _backend(snapshot.get("host", {})).leftovers(snapshot)


def report(snapshot: dict, version: str = "") -> Report:
    manager = backends.name_for(snapshot["host"])
    found_a, ran_a = security(snapshot)
    found_b, ran_b = leftovers(snapshot)
    findings, checks = found_a + found_b, ran_a + ran_b
    sources = tuple(
        {
            "id": name,
            "argv": source.get("argv", []),
            "exit_code": source.get("exit_code"),
            "truncated": bool(source.get("truncated")),
        }
        for name, source in sorted(snapshot["sources"].items())
    )
    asked = [
        check
        for check in checks
        if check.id != "packages.broken" and check.reason != "not_built_yet"
    ]
    unsupported = bool(asked) and all(check.status == "unsupported" for check in asked)
    errors = ()
    if unsupported:
        errors = (
            "Athena only understands dnf and apt so far, and this system doesn't have "
            f"{'apt-get' if manager == 'apt' else manager}.",
        )
    bad = any(check.status in ("failed", "unsupported") for check in checks)
    return Report(
        "packages",
        "check",
        "error" if unsupported else ("partial" if bad else "ok"),
        snapshot["host"],
        sources,
        tuple(checks),
        tuple(findings),
        errors,
        version,
        str(snapshot.get("collected_at", "")),
        contract.EXIT_MISSING_CAPABILITY if unsupported else contract.EXIT_OK,
    )
