"""Package health: updates, security fixes, leftovers and broken dependencies.

Everything comes from what's already downloaded, so nothing goes over the network. It says how old
that is. apt, dnf (5 and 4), pacman, zypper and apk are read. Which one applies comes from the
snapshot's host, so a saved snapshot answers the same anywhere.
"""

from datetime import UTC, datetime

from athena import contract
from athena.contract import Check, Finding, Report
from athena.domains.system import host as system_host
from athena.domains.system.backends import (
    ALL_CHECKS,
    EVERYTHING,
    FAST,
    MAX_LISTED,
    STALE_DAYS,
    apk,
    apt,
    dnf,
    dnf4,
    name_for,
    pacman,
    unsupported_hint,
    zypper,
)

__all__ = ["MAX_LISTED", "STALE_DAYS"]
SNAPSHOT_SCHEMA = "athena.packages-snapshot/0"
DOMAIN = "system"
CACHE_DIR = dnf.CACHE_DIR
MAX_AT_ONCE = dnf.MAX_AT_ONCE
parse_advisories = dnf.parse_advisories
parse_upgrades = dnf.parse_upgrades
MODULES = {
    "apt": apt,
    "dnf": dnf,
    "dnf4": dnf4,
    "pacman": pacman,
    "zypper": zypper,
    "apk": apk,
}
# The program each backend runs, for the message when it isn't there.
PROGRAMS = {
    "apt": "apt-get",
    "dnf": "dnf",
    "dnf4": "dnf",
    "pacman": "pacman",
    "zypper": "zypper",
    "apk": "apk",
}


def _backend(host: dict):
    return MODULES.get(name_for(host))


def collect_sources(names: tuple[str, ...] = EVERYTHING, host: dict | None = None) -> dict:
    """Ask the package manager. `names` are dnf's questions; each backend takes its nearest ones."""
    module = _backend(host or {})
    if module is None:
        return {}
    if module is apt:
        return apt.collect_sources(fast=names == FAST)
    return module.collect_sources(names)


def cache_updated(host: dict | None = None) -> str:
    module = _backend(host or {})
    return module.cache_updated() if module else ""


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


def _none_checks(ids: tuple[str, ...] = ALL_CHECKS) -> tuple[Check, ...]:
    """Checks for a system no backend reads: each is unsupported, so none looks fine."""
    return tuple(Check(check_id, "unsupported", "no_backend") for check_id in ids)


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    """Security fixes and ordinary updates, for the overview too."""
    module = _backend(snapshot.get("host", {}))
    if module is None:
        return [], list(_none_checks(ALL_CHECKS[:2]))
    return module.security(snapshot)


def leftovers(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    module = _backend(snapshot.get("host", {}))
    if module is None:
        return [], list(_none_checks(ALL_CHECKS[2:]))
    return module.leftovers(snapshot)


def report(snapshot: dict, version: str = "") -> Report:
    host = snapshot["host"]
    stamp = str(snapshot.get("collected_at", ""))
    module = _backend(host)
    if module is None:
        return Report(
            "packages",
            "check",
            "error",
            host,
            (),
            _none_checks(),
            (),
            (unsupported_hint(host),),
            version,
            stamp,
            contract.EXIT_MISSING_CAPABILITY,
        )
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
        program = PROGRAMS.get(name_for(host), "the package manager")
        errors = (f"{program} isn't installed or can't run, so Athena can't read these packages.",)
    bad = any(check.status in ("failed", "unsupported") for check in checks)
    return Report(
        "packages",
        "check",
        "error" if unsupported else ("partial" if bad else "ok"),
        host,
        sources,
        tuple(checks),
        tuple(findings),
        errors,
        version,
        stamp,
        contract.EXIT_MISSING_CAPABILITY if unsupported else contract.EXIT_OK,
    )
