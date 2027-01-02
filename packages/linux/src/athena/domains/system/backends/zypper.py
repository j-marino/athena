"""openSUSE's zypper, asked only from the repository data already downloaded.

zypper skips any repository whose data has expired, and then still says "No updates found." So
an expired warning is a "can't tell", never an all-clear. Nothing here refreshes or locks.
"""

from athena.contract import Action, Check, Finding
from athena.domains.system.backends import (
    ask,
    expired,
    finding,
    listed,
    not_read,
    printed,
    safe_names,
    table,
    usable,
)

# What zypper prints when there's nothing to list, and the exit codes that mean "updates are there".
NONE_FOUND = ("No updates found.", "No packages found.", "There are no package locks defined.")
UPDATES_EXIT = (100, 101)
_BASIS = "From zypper's repository data, read without a refresh."
_SEVERITY = ("critical", "important", "moderate", "low", "unrated")
_UPGRADE = ("sudo", "zypper", "update")
_PATCH_SECURITY = ("sudo", "zypper", "patch", "--category", "security")
_REFRESH = ("sudo", "zypper", "refresh")


def collect_sources(names: tuple[str, ...]) -> dict:
    return ask("zypper", (*names, "held"))


def cache_updated() -> str:
    """zypper keeps no single date for its data, so the age isn't shown."""
    return ""


def _names(source: dict | None) -> list[str]:
    """Names listed. Rows are true even if zypper skipped some repositories or failed after."""
    return safe_names(" ".join(row["Name"] for row in table(printed(source), "Name")))


def _answer(check_id: str, source: dict | None, allowed: tuple[int, ...] = ()) -> Check:
    """Whether a list question can say something is missing, or that nothing is."""
    if source is None or not usable(source, allowed):
        return not_read(check_id, source)
    text = source["stdout"]
    if expired(text):
        # The listed ones are real, but zypper left out the rest, so "none" can't be said.
        return Check(check_id, "failed", "expired_data")
    if table(text, "Name") or any(phrase in text for phrase in NONE_FOUND):
        return Check(check_id, "ran")
    return Check(check_id, "failed", "unreadable")


def _stale(sources: dict) -> list[Finding]:
    if not any(expired(s.get("stdout", "")) for s in sources.values() if s):
        return []
    return [
        finding(
            "updates.stale_data",
            "packages:cache",
            "medium",
            "certain",
            "zypper's own warning about its repository data.",
            "Some repository data has expired, so zypper skipped it",
            "Updates in those repositories aren't listed, and zypper still says there are none. "
            "Athena doesn't refresh them, since that uses the network.",
            Action(
                "refresh",
                "To refresh them",
                _REFRESH,
                "system_change",
                needs_root=True,
                needs_network=True,
            ),
        )
    ]


def _updates(source: dict | None) -> list[Finding]:
    names = _names(source)
    if not names:
        return []
    return [
        finding(
            "updates.available",
            "packages:upgrades",
            "info",
            "certain",
            _BASIS,
            f"{len(names)} updates are available",
            f"For example: {listed(names)}.",
            Action(
                "upgrade",
                "To install them",
                _UPGRADE,
                "system_change",
                needs_root=True,
                needs_network=True,
            ),
        )
    ]


def _security(source: dict | None, ran: bool) -> list[Finding]:
    rows = table(printed(source), "Name", "Severity")
    counts = dict.fromkeys(_SEVERITY, 0)
    for row in rows:
        level = row["Severity"].lower()
        counts[level if level in counts else "unrated"] += 1
    total = sum(counts.values())
    if not total:
        # Only a full answer can say there's none.
        return [] if not ran else [_no_security()]
    severity = "high" if counts["critical"] else "medium" if counts["important"] else "low"
    levels = ", ".join(f"{counts[s]} {s}" for s in _SEVERITY if counts[s])
    return [
        finding(
            "updates.security",
            "packages:security",
            severity,
            "certain",
            _BASIS,
            f"{total} security update{'s' if total != 1 else ''} waiting: {levels}",
            "These fix known security problems in programs you have installed.",
            Action(
                "upgrade",
                "To install them",
                _PATCH_SECURITY,
                "system_change",
                needs_root=True,
                needs_network=True,
            ),
        )
    ]


def _no_security() -> Finding:
    return finding(
        "updates.no_security",
        "packages:security",
        "info",
        "likely",
        _BASIS,
        "No security updates are waiting",
        "That's as of the repository data zypper has, which Athena doesn't refresh.",
    )


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    """Security fixes and ordinary updates, and the locks that hold packages back."""
    sources = snapshot["sources"]
    checks = [
        _answer("updates.security", sources.get("security"), UPDATES_EXIT),
        _answer("updates.upgrades", sources.get("upgrades"), UPDATES_EXIT),
    ]
    findings = _security(sources.get("security"), checks[0].status == "ran")
    findings += _updates(sources.get("upgrades"))
    findings += _held(sources) + _stale(sources)
    return findings, checks


def _held(sources: dict) -> list[Finding]:
    names = _names(sources.get("held"))
    if not names:
        return []
    return [
        finding(
            "updates.kept_back",
            "packages:kept-back",
            "low",
            "certain",
            _BASIS,
            f"{len(names)} packages are locked, so zypper won't update them",
            f"{listed(names)}. They miss security fixes too. `zypper locks` shows each lock.",
        )
    ]


def leftovers(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    sources = snapshot["sources"]
    findings, checks = [], []
    checks.append(Check("packages.duplicates", "unsupported", "not_built_yet"))
    unneeded = sources.get("unneeded")
    checks.append(_answer("packages.unneeded", unneeded))
    names = _names(unneeded)
    if names:
        findings.append(
            finding(
                "packages.unneeded",
                "packages:unneeded",
                "info",
                "possible",
                "zypper only knows nothing requires these. It can't know whether you use them.",
                f"{len(names)} packages may no longer be needed",
                f"Nothing installed needs them: {listed(names)}. You could still be using one "
                "directly, so read what zypper lists before saying yes.",
                Action(
                    "remove",
                    "To review and remove them. It asks first",
                    ("sudo", "zypper", "remove", *names),
                    "system_change",
                    needs_root=True,
                    undo=("sudo", "zypper", "install", *names),
                ),
            )
        )
    orphaned = sources.get("extras")
    checks.append(_answer("packages.extras", orphaned))
    names = _names(orphaned)
    if names:
        findings.append(
            finding(
                "packages.extras",
                "packages:extras",
                "low",
                "certain",
                _BASIS,
                f"{len(names)} packages don't come from any repository you have",
                f"So they won't get updates, including security fixes: {listed(names)}.",
            )
        )
    findings += _broken(sources, checks)
    return findings, checks


def _broken(sources: dict, checks: list[Check]) -> list[Finding]:
    source = sources.get("check")
    if source is None:
        checks.append(Check("packages.broken", "skipped", "slow_add_deep"))
        return []
    text = source.get("stdout", "")
    if usable(source) and "satisfied" in text:
        checks.append(Check("packages.broken", "ran"))
        return [
            finding(
                "packages.healthy",
                "packages:broken",
                "info",
                "certain",
                "zypper verify checks the dependencies of every installed package.",
                "No broken dependencies",
                "Everything installed has what it needs.",
            )
        ]
    problems = [line.strip() for line in text.splitlines() if line.strip().startswith("Problem")]
    if problems:
        checks.append(Check("packages.broken", "ran"))
        return [
            finding(
                "packages.broken",
                "packages:broken",
                "high",
                "certain",
                "zypper verify checks the dependencies of every installed package.",
                "Some packages have broken dependencies",
                f"Programs may fail to start: {listed(problems)}",
            )
        ]
    checks.append(not_read("packages.broken", source))
    return []
