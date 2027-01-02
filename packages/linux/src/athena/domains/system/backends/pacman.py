"""Arch's pacman, asked only from the databases already downloaded. Nothing is refreshed or locked.

Two things are easy to get wrong here. pacman exits 0 with a warning when a repository's database
was never downloaded, so a missing one is checked for first. And `pacman -Sy` on its own makes a
partial upgrade, so the only refresh offered is `pacman -Syu`.
"""

import re
from pathlib import Path

from athena.contract import Action, Check, Finding
from athena.domains.system.backends import (
    age_days,
    ask,
    finding,
    iso,
    listed,
    no_check,
    not_read,
    printed,
    safe_names,
    stale_finding,
    usable,
)

CONF = Path("/etc/pacman.conf")
SYNC = Path("/var/lib/pacman/sync")
LOCK = Path("/var/lib/pacman/db.lck")
# pacman exits 1 and prints nothing when there's nothing to list. That's an answer, not a failure.
NONE_FOUND = (1,)
_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*$", re.MULTILINE)
_IGNORE = re.compile(r"^\s*IgnorePkg\s*=\s*(.+?)\s*$", re.MULTILINE)
_BASIS = "From pacman's downloaded databases, read without a refresh."
_UPGRADE = ("sudo", "pacman", "-Syu")
_REMOVE = ("sudo", "pacman", "-Rs")
_RESTORE = ("sudo", "pacman", "-S")


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def repositories(conf: str) -> list[str]:
    return [name for name in _SECTION.findall(conf) if name != "options"]


def held(conf: str) -> list[str]:
    """Packages pacman.conf says to keep at their version (IgnorePkg)."""
    return safe_names(" ".join(_IGNORE.findall(conf)))


def collect_sources(names: tuple[str, ...]) -> dict:
    """The questions pacman is asked, and what /etc and /var say about its databases."""
    sources = ask("pacman", names)
    conf = _read(CONF)
    if conf is None:
        sources["lists"] = {"argv": [], "exit_code": None, "failure": "unreadable", "stdout": ""}
    else:
        missing = [name for name in repositories(conf) if not (SYNC / f"{name}.db").is_file()]
        sources["lists"] = {"argv": [], "exit_code": 0, "failure": "", "stdout": " ".join(missing)}
        sources["held"] = {
            "argv": [],
            "exit_code": 0,
            "failure": "",
            "stdout": " ".join(held(conf)),
        }
    sources["lock"] = {
        "argv": [],
        "exit_code": 0,
        "failure": "",
        "stdout": "1" if LOCK.exists() else "",
    }
    return sources


def cache_updated(sync: Path = SYNC) -> str:
    """When the databases were last downloaded, from the newest one's date."""
    try:
        return iso(max(file.stat().st_mtime for file in sync.glob("*.db")))
    except (OSError, ValueError):
        return ""


def _blocked(check_id: str, snapshot: dict) -> Check | None:
    """Why the repository databases can't be trusted, as a check. None if they can."""
    source = snapshot["sources"].get("lists")
    if source is None:
        return Check(check_id, "skipped", "not_asked")
    if source.get("failure"):
        return Check(check_id, "failed", source["failure"])
    if source["stdout"].strip():
        # pacman would quietly leave these repositories out of every answer.
        return Check(check_id, "failed", "no_package_lists")
    return None


def _first_words(text: str) -> list[str]:
    """The first word of each line: the package name in `pacman -Qu` and `-Qdtq` output.

    `-Qu` also lists packages held on purpose, marked [ignored], which -Syu would skip.
    """
    return [
        line.split()[0]
        for line in text.splitlines()
        if line.strip() and not line.rstrip().endswith("[ignored]")
    ]


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = [], []
    checks.append(no_check("updates.security", "not_marked"))
    blocked = _blocked("updates.upgrades", snapshot)
    source = snapshot["sources"].get("upgrades")
    # Updates it listed are real even if a repository was left out. Only "none" needs every one.
    if blocked:
        checks.append(blocked)
    elif usable(source, NONE_FOUND):
        checks.append(Check("updates.upgrades", "ran"))
    else:
        checks.append(not_read("updates.upgrades", source))
    upgrades = safe_names("\n".join(_first_words(printed(source))))
    if upgrades:
        findings.append(
            finding(
                "updates.available",
                "packages:upgrades",
                "info",
                "certain",
                _BASIS,
                f"{len(upgrades)} updates are available",
                f"For example: {listed(upgrades)}.",
                Action(
                    "upgrade",
                    "To install them",
                    _UPGRADE,
                    "system_change",
                    needs_root=True,
                    needs_network=True,
                ),
            )
        )
        findings.append(
            finding(
                "updates.partial",
                "packages:upgrades",
                "info",
                "certain",
                _BASIS,
                "On Arch, always upgrade with pacman -Syu",
                "pacman -Sy on its own makes a partial upgrade, which can break programs. Upgrade "
                "the lists and the packages together, which is the only safe way.",
            )
        )
    findings += _held(snapshot)
    findings += stale_finding(age_days(snapshot), _UPGRADE, network=True)
    return findings, checks


def _held(snapshot: dict) -> list[Finding]:
    source = snapshot["sources"].get("held")
    names = safe_names(source["stdout"]) if source and not source.get("failure") else []
    if not names:
        return []
    return [
        finding(
            "updates.kept_back",
            "packages:kept-back",
            "low",
            "certain",
            "From IgnorePkg in /etc/pacman.conf.",
            f"{len(names)} packages are held back on purpose",
            f"{listed(names)}. pacman won't update them, so they miss security fixes too. "
            "Remove them from IgnorePkg if you no longer need the hold.",
        )
    ]


def _lock(snapshot: dict) -> list[Finding]:
    source = snapshot["sources"].get("lock")
    if not source or not source.get("stdout"):
        return []
    return [
        finding(
            "packages.broken",
            "packages:broken",
            "high",
            "possible",
            "Pacman's lock file is still there.",
            "A pacman run was stopped partway, or one is running right now",
            "If none is running, the packages it was changing may be half installed. Run "
            "sudo pacman -Dk to see what's wrong, or sudo pacman -Syu to finish the upgrade.",
        )
    ]


def leftovers(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    sources = snapshot["sources"]
    findings, checks = [], []
    source = sources.get("unneeded")
    if usable(source, NONE_FOUND):
        checks.append(Check("packages.unneeded", "ran"))
    else:
        checks.append(not_read("packages.unneeded", source))
    names = safe_names("\n".join(_first_words(printed(source))))
    if names:
        findings.append(
            finding(
                "packages.unneeded",
                "packages:unneeded",
                "info",
                "possible",
                "pacman only knows nothing requires these. It can't know whether you use them.",
                f"{len(names)} packages may no longer be needed",
                "They were installed as dependencies, and nothing needs them now: "
                f"{listed(names)}. You could still be using one directly, so read the list "
                "before saying yes.",
                Action(
                    "remove",
                    "To review and remove them. It asks first",
                    (*_REMOVE, *names),
                    "system_change",
                    needs_root=True,
                    undo=(*_RESTORE, *names),
                ),
            )
        )
    blocked = _blocked("packages.extras", snapshot)
    extras = sources.get("extras")
    if blocked:
        checks.append(blocked)
    elif usable(extras, NONE_FOUND):
        checks.append(Check("packages.extras", "ran"))
        names = safe_names("\n".join(_first_words(extras["stdout"])))
        if names:
            findings.append(
                finding(
                    "packages.extras",
                    "packages:extras",
                    "info",
                    "likely",
                    _BASIS,
                    f"{len(names)} packages don't come from the official repositories",
                    "Usually the AUR or a package built by hand, so pacman won't update them: "
                    f"{listed(names)}.",
                )
            )
    else:
        checks.append(not_read("packages.extras", extras))
    checks.append(no_check("packages.duplicates", "not_built_yet"))
    findings += _lock(snapshot)
    check = sources.get("check")
    if check is None:
        checks.append(Check("packages.broken", "skipped", "slow_add_deep"))
    elif usable(check):
        checks.append(Check("packages.broken", "ran"))
        findings.append(
            finding(
                "packages.healthy",
                "packages:broken",
                "info",
                "certain",
                "pacman -Dk checks its own database.",
                "The package database is consistent",
                "Everything installed has what it needs.",
            )
        )
    elif check.get("failure") == "failed" and check.get("stdout", "").strip():
        checks.append(Check("packages.broken", "ran"))
        problems = [line.strip() for line in check["stdout"].splitlines() if line.strip()]
        findings.append(
            finding(
                "packages.broken",
                "packages:broken",
                "high",
                "certain",
                "pacman -Dk checks its own database.",
                "pacman found problems in its database",
                f"Programs may fail to start: {listed(problems)}.",
            )
        )
    else:
        checks.append(not_read("packages.broken", check))
    return findings, checks
