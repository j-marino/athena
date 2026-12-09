"""Package health on Fedora: updates, security fixes, leftovers and broken dependencies.

Everything comes from what's already downloaded, so nothing goes over the network. It says how old
that is. Other package managers report that they're not supported yet, rather than guessing.
"""

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from athena import contract
from athena.contract import Action, Check, Evidence, Finding, Report
from athena.domains.system import host as system_host
from athena.safety import probe

SNAPSHOT_SCHEMA = "athena.packages-snapshot/0"
DOMAIN = "system"
CACHE_DIR = Path("/var/cache/libdnf5")
STALE_DAYS = 7
MAX_LISTED = 8
MAX_AT_ONCE = 3
FAST = ("security", "upgrades")
EVERYTHING = (*FAST, "unneeded", "extras", "duplicates")
_SEVERE = {"Critical": "high", "Important": "medium"}
_FEDORA_RELEASE = re.compile(r"\.fc(\d+)\b")
_ROW = re.compile(r"^(?P<name>\S+)\s+(?P<version>\S+)\s+(?P<repo>\S+)\s*$")
_NEVRA_NAME = re.compile(r"^(?P<name>.+?)-(?:\d+:)?[^-]+-[^-]+$")
_UPGRADE_SECURITY = ("sudo", "dnf", "upgrade", "--security")
_UNDO = ("sudo", "dnf", "history", "undo", "last")


def collect_sources(names: tuple[str, ...] = EVERYTHING) -> dict:
    """Ask dnf, only from its cache, several at once since most of the time is spent waiting.

    Each is a separate dnf, about 200 MB for a moment, so `check`, the slow one, runs last.
    """
    quick = [name for name in names if name != "check"]
    with ThreadPoolExecutor(max_workers=MAX_AT_ONCE) as pool:
        results = dict(zip(quick, pool.map(probe.run_dnf, quick), strict=True))
    if "check" in names:
        results["check"] = probe.run_dnf("check")
    return {
        name: {
            "argv": list(result.argv),
            "exit_code": result.exit_code,
            "failure": result.failure,
            "stdout": result.stdout,
            "truncated": result.truncated,
        }
        for name, result in results.items()
    }


def cache_updated() -> str:
    try:
        stamp = CACHE_DIR.stat().st_mtime
    except OSError:
        return ""
    return datetime.fromtimestamp(stamp, UTC).isoformat(timespec="seconds")


def collect(deep: bool = False) -> dict:
    names = (*EVERYTHING, "check") if deep else EVERYTHING
    return {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "packages",
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": system_host.describe(),
        "cache_updated": cache_updated(),
        "sources": collect_sources(names),
    }


class BadSnapshot(Exception):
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


def _finding(rule, subject, severity, confidence, basis, title, detail, *actions, **extra):
    return Finding(
        rule,
        subject,
        DOMAIN,
        severity,
        confidence,
        basis,
        title,
        detail,
        extra.get("evidence", ()),
        tuple(actions),
        extra.get("lessons", ("packages",)),
        extra.get("external", True),
    )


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


def _listed(names: list[str]) -> str:
    shown = ", ".join(names[:MAX_LISTED])
    return shown + (f", and {len(names) - MAX_LISTED} more" if len(names) > MAX_LISTED else "")


def _age_days(snapshot: dict) -> int | None:
    try:
        then = datetime.fromisoformat(str(snapshot.get("cache_updated")))
        now = datetime.fromisoformat(str(snapshot.get("collected_at")))
    except ValueError:
        return None
    return max(0, (now - then).days)


def _usable(source: dict | None, also: tuple[int, ...] = ()) -> bool:
    return bool(source) and (not source.get("failure") or source.get("exit_code") in also)


def _not_read(check_id: str, source: dict | None) -> Check:
    failure = (source or {}).get("failure", "")
    if failure == "missing_program":
        return Check(check_id, "unsupported", "missing_program")
    if source is None:
        return Check(check_id, "skipped", "not_asked")
    return Check(check_id, "failed", failure or "unreadable")


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    """Security fixes and ordinary updates, for the overview too."""
    sources = snapshot["sources"]
    findings, checks = [], []
    age = _age_days(snapshot)
    note = "" if age is None else f" This is from repository data {age} days old."
    basis = "From dnf's already downloaded repository data." + note
    source = sources.get("security")
    if _usable(source):
        checks.append(Check("updates.security", "ran"))
        found = parse_advisories(source["stdout"])
        count = sum(len(ids) for ids in found.values())
        if count:
            severity = next((_SEVERE[s] for s in ("Critical", "Important") if found.get(s)), "low")
            levels = ", ".join(f"{len(ids)} {name.lower()}" for name, ids in sorted(found.items()))
            findings.append(
                _finding(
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
        else:
            findings.append(
                _finding(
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
        checks.append(_not_read("updates.security", source))
    source = sources.get("upgrades")
    if _usable(source, (100,)):
        checks.append(Check("updates.upgrades", "ran"))
        upgrades, replaced = parse_upgrades(source["stdout"])
        if upgrades:
            findings.append(
                _finding(
                    "updates.available",
                    "packages:upgrades",
                    "info",
                    "certain",
                    basis,
                    f"{len(upgrades)} updates are available",
                    f"For example: {_listed(upgrades)}.",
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
                _finding(
                    "updates.replaced",
                    "packages:obsoleted",
                    "low",
                    "certain",
                    basis,
                    f"An update would replace {len(replaced)} installed packages",
                    f"{_listed(sorted(set(replaced)))}. Another package says it takes over from "
                    "these, often from a repository you added. dnf shows what it would do and asks "
                    "first, so read that list before you agree.",
                )
            )
    else:
        checks.append(_not_read("updates.upgrades", source))
    if age is not None and age > STALE_DAYS:
        findings.append(
            _finding(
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
    if _usable(source):
        checks.append(Check("packages.unneeded", "ran"))
        names = [_short(name) for name in _names(source["stdout"])]
        if names:
            findings.append(
                _finding(
                    "packages.unneeded",
                    "packages:unneeded",
                    "info",
                    "possible",
                    "dnf only knows nothing depends on these. It can't know whether you use them.",
                    f"{len(names)} packages may no longer be needed",
                    f"Nothing installed depends on them, and they weren't installed on purpose: "
                    f"{_listed(names)}. You could still be using one directly, so read what dnf "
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
        checks.append(_not_read("packages.unneeded", source))
    source = sources.get("extras")
    if _usable(source):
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
                _finding(
                    "packages.extras",
                    "packages:extras",
                    "low" if older else "info",
                    "likely",
                    basis,
                    f"{len(names)} packages don't come from any repository you have",
                    "So they won't get updates, including security fixes. "
                    + (
                        f"{len(older)} are left over from older Fedora versions: {_listed(older)}. "
                        "Remove any you don't use."
                        if older
                        else f"They are: {_listed([_short(name) for name in names])}."
                    ),
                )
            )
    else:
        checks.append(_not_read("packages.extras", source))
    source = sources.get("duplicates")
    if _usable(source):
        checks.append(Check("packages.duplicates", "ran"))
        names = _names(source["stdout"])
        if names:
            findings.append(
                _finding(
                    "packages.duplicates",
                    "packages:duplicates",
                    "medium",
                    "certain",
                    basis,
                    f"{len(names)} duplicate package versions are installed",
                    f"{_listed(names)}. This often follows an update that was interrupted, and it "
                    "can stop later updates working.",
                )
            )
    else:
        checks.append(_not_read("packages.duplicates", source))
    source = sources.get("check")
    if source is None:
        checks.append(Check("packages.broken", "skipped", "slow_add_deep"))
    elif _usable(source):
        checks.append(Check("packages.broken", "ran"))
        findings.append(
            _finding(
                "packages.healthy",
                "packages:broken",
                "info",
                "certain",
                basis,
                "No broken dependencies",
                "Everything installed has what it needs.",
            )
        )
    elif source.get("failure") == "failed" and source.get("stdout", "").strip():
        checks.append(Check("packages.broken", "ran"))
        rows = _names(source["stdout"])
        findings.append(
            _finding(
                "packages.broken",
                "packages:broken",
                "high",
                "certain",
                basis,
                "Some packages have broken dependencies",
                f"Programs may fail to start, and updates may refuse to run: {_listed(rows)}",
            )
        )
    else:
        checks.append(_not_read("packages.broken", source))
    return findings, checks


def report(snapshot: dict, version: str = "") -> Report:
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
    asked = [check for check in checks if check.id != "packages.broken"]
    unsupported = bool(asked) and all(check.status == "unsupported" for check in asked)
    errors = ()
    if unsupported:
        errors = ("Athena only understands dnf so far, and this system doesn't have it.",)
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
