"""Fedora's dnf, asked only from the data it has already downloaded."""

import re
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

from athena.contract import Action, Check, Evidence, Finding
from athena.domains.system.backends import (
    STALE_DAYS,
    age_days,
    as_source,
    finding,
    iso,
    listed,
    not_read,
    printed,
    usable,
)
from athena.safety import probe

CACHE_DIR = Path("/var/cache/libdnf5")
MAX_AT_ONCE = 3
EACH = 300 * 1024 * 1024  # What one dnf takes, with room to spare.
FAST = ("security", "upgrades")
EVERYTHING = (*FAST, "unneeded", "extras", "duplicates")
_SEVERE = {"Critical": "high", "Important": "medium"}
_FEDORA_RELEASE = re.compile(r"\.fc(\d+)\b")
_ROW = re.compile(r"^(?P<name>\S+)\s+(?P<version>\S+)\s+(?P<repo>\S+)\s*$")
_NEVRA_NAME = re.compile(r"^(?P<name>.+?)-(?:\d+:)?[^-]+-[^-]+$")
_UPGRADE_SECURITY = ("sudo", "dnf", "upgrade", "--security")
_UNDO = ("sudo", "dnf", "history", "undo", "last")


def at_once() -> int:
    """How many to run together, by the memory that's free. One at a time on a small machine."""
    try:
        memory = Path("/proc/meminfo").read_text(encoding="ascii")
        free = int(memory.split("MemAvailable:")[1].split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        return 1
    return max(1, min(MAX_AT_ONCE, free // (2 * EACH)))


def collect_sources(names: tuple[str, ...] = EVERYTHING, v4: bool = False) -> dict:
    """Ask dnf, only from its cache, several at once if there's memory for it.

    Each is a separate dnf, about 200 MB for a moment, so `check`, the slow one, runs last.
    """
    quick = [name for name in names if name != "check"]
    with ThreadPoolExecutor(max_workers=at_once()) as pool:
        results = dict(zip(quick, pool.map(partial(probe.run_dnf, v4=v4), quick), strict=True))
    refused = [name for name, result in results.items() if result.failure == "permission_denied"]
    if refused and not v4:
        with probe.dnf_cache_view() as view:
            # One first, so the others find the index it wrote instead of each making their own.
            for name in refused:
                results[name] = probe.run_dnf(name, cache=view)
    if "check" in names:
        results["check"] = probe.run_dnf("check", v4=v4)
    return {name: as_source(result) for name, result in results.items()}


def cache_updated(folder: Path = CACHE_DIR) -> str:
    try:
        stamp = folder.stat().st_mtime
    except OSError:
        return ""
    return iso(stamp)


def parse_advisories(text: str) -> dict[str, set[str]]:
    """Advisories by severity: the id, for each one listed."""
    found: dict[str, set[str]] = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[1] == "security" and fields[0] != "Name":
            found.setdefault(fields[2], set()).add(fields[0])
    return found


def parse_upgrades(text: str) -> tuple[list[str], list[str]]:
    """Packages with an update, and those another package would replace."""
    upgrades, replaced = [], []
    in_obsoleting = False
    for line in text.splitlines():
        if line.startswith("Obsoleting packages"):
            in_obsoleting = True
            continue
        if not line.strip() or line.startswith((" ", "\t")):
            continue
        match = _ROW.match(line)
        if match:
            (replaced if in_obsoleting else upgrades).append(match["name"])
    return upgrades, replaced


def _names(text: str) -> list[str]:
    return [line.strip().removeprefix("- ") for line in text.splitlines() if line.strip()]


def _short(nevra: str) -> str:
    match = _NEVRA_NAME.match(nevra)
    return match["name"] if match else nevra


def security(snapshot: dict, advisories=parse_advisories) -> tuple[list[Finding], list[Check]]:
    """Security fixes and ordinary updates, for the overview too."""
    sources = snapshot["sources"]
    findings, checks = [], []
    age = age_days(snapshot)
    note = "" if age is None else f" This is from repository data {age} days old."
    basis = "From dnf's already downloaded repository data." + note
    source = sources.get("security")
    # What dnf printed is real even if it then failed partway. Only "none" needs a full answer.
    found = advisories(printed(source))
    count = sum(len(ids) for ids in found.values())
    if count:
        severity = next((_SEVERE[s] for s in ("Critical", "Important") if found.get(s)), "low")
        levels = ", ".join(f"{len(ids)} {name.lower()}" for name, ids in sorted(found.items()))
        findings.append(
            finding(
                "updates.security",
                "packages:security",
                severity,
                "certain",
                basis,
                f"{count} security update{'s' if count != 1 else ''} waiting: {levels}",
                "These fix known security problems in programs you have installed.",
                Action(
                    "upgrade",
                    "To install them",
                    _UPGRADE_SECURITY,
                    "system_change",
                    needs_root=True,
                    needs_network=True,
                    undo=_UNDO,
                ),
                evidence=(Evidence("security", "metric", "advisories", count),),
            )
        )
    if usable(source):
        checks.append(Check("updates.security", "ran"))
        if not count:
            findings.append(
                finding(
                    "updates.no_security",
                    "packages:security",
                    "info",
                    "likely",
                    basis,
                    "No security updates are waiting",
                    "That's as of when your repository data was last refreshed.",
                )
            )
    else:
        checks.append(not_read("updates.security", source))
    source = sources.get("upgrades")
    upgrades, replaced = parse_upgrades(printed(source))
    if upgrades:
        findings.append(
            finding(
                "updates.available",
                "packages:upgrades",
                "info",
                "certain",
                basis,
                f"{len(upgrades)} updates are available",
                f"For example: {listed(upgrades)}.",
                Action(
                    "upgrade",
                    "To install them",
                    ("sudo", "dnf", "upgrade"),
                    "system_change",
                    needs_root=True,
                    needs_network=True,
                    undo=_UNDO,
                ),
            )
        )
    if replaced:
        findings.append(
            finding(
                "updates.replaced",
                "packages:obsoleted",
                "low",
                "certain",
                basis,
                f"An update would replace {len(replaced)} installed packages",
                f"{listed(sorted(set(replaced)))}. Another package says it takes over from "
                "these, often from a repository you added. dnf shows what it would do and asks "
                "first, so read that list before you agree.",
            )
        )
    if usable(source, (100,)):
        checks.append(Check("updates.upgrades", "ran"))
    else:
        checks.append(not_read("updates.upgrades", source))
    if age is not None and age > STALE_DAYS:
        findings.append(
            finding(
                "updates.stale_data",
                "packages:cache",
                "low",
                "certain",
                "The date of dnf's downloaded repository data.",
                f"Repository data is {age} days old",
                "So there may be newer updates than Athena can see. Athena doesn't refresh it, "
                "since that uses the network.",
                Action(
                    "refresh",
                    "To refresh it",
                    ("sudo", "dnf", "makecache"),
                    "system_change",
                    needs_root=True,
                    needs_network=True,
                ),
            )
        )
    return findings, checks


def leftovers(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    sources = snapshot["sources"]
    findings, checks = [], []
    basis = "From dnf and its downloaded repository data."
    source = sources.get("unneeded")
    if usable(source):
        checks.append(Check("packages.unneeded", "ran"))
        names = [_short(name) for name in _names(source["stdout"])]
        if names:
            findings.append(
                finding(
                    "packages.unneeded",
                    "packages:unneeded",
                    "info",
                    "possible",
                    "dnf only knows nothing depends on these. It can't know whether you use them.",
                    f"{len(names)} packages may no longer be needed",
                    f"Nothing installed depends on them, and they weren't installed on purpose: "
                    f"{listed(names)}. You could still be using one directly, so read what dnf "
                    "lists before saying yes.",
                    Action(
                        "remove",
                        "To review and remove them. It asks first",
                        ("sudo", "dnf", "autoremove"),
                        "system_change",
                        needs_root=True,
                        undo=_UNDO,
                    ),
                )
            )
    else:
        checks.append(not_read("packages.unneeded", source))
    source = sources.get("extras")
    if usable(source):
        checks.append(Check("packages.extras", "ran"))
        names = _names(source["stdout"])
        version = str(snapshot["host"].get("os_version", ""))
        older = []
        for name in names:
            match = _FEDORA_RELEASE.search(name)
            if match and version.isdecimal() and int(match[1]) < int(version):
                older.append(_short(name))
        if names:
            findings.append(
                finding(
                    "packages.extras",
                    "packages:extras",
                    "low" if older else "info",
                    "likely",
                    basis,
                    f"{len(names)} packages don't come from any repository you have",
                    "So they won't get updates, including security fixes. "
                    + (
                        f"{len(older)} are left over from older Fedora versions: {listed(older)}. "
                        "Remove any you don't use."
                        if older
                        else f"They are: {listed([_short(name) for name in names])}."
                    ),
                )
            )
    else:
        checks.append(not_read("packages.extras", source))
    source = sources.get("duplicates")
    if usable(source):
        checks.append(Check("packages.duplicates", "ran"))
        names = _names(source["stdout"])
        if names:
            findings.append(
                finding(
                    "packages.duplicates",
                    "packages:duplicates",
                    "medium",
                    "certain",
                    basis,
                    f"{len(names)} duplicate package versions are installed",
                    f"{listed(names)}. This often follows an update that was interrupted, and it "
                    "can stop later updates working.",
                )
            )
    else:
        checks.append(not_read("packages.duplicates", source))
    source = sources.get("check")
    if source is None:
        checks.append(Check("packages.broken", "skipped", "slow_add_deep"))
    elif usable(source):
        checks.append(Check("packages.broken", "ran"))
        findings.append(
            finding(
                "packages.healthy",
                "packages:broken",
                "info",
                "certain",
                basis,
                "No broken dependencies",
                "Everything installed has what it needs.",
            )
        )
    elif (
        source.get("failure") in ("failed", "permission_denied")
        and source.get("stdout", "").strip()
    ):
        checks.append(Check("packages.broken", "ran"))
        rows = _names(source["stdout"])
        findings.append(
            finding(
                "packages.broken",
                "packages:broken",
                "high",
                "certain",
                basis,
                "Some packages have broken dependencies",
                f"Programs may fail to start, and updates may refuse to run: {listed(rows)}",
            )
        )
    else:
        checks.append(not_read("packages.broken", source))
    return findings, checks
