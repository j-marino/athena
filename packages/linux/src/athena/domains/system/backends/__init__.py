"""What the package managers have in common. Each one has a module beside this one."""

import re
from datetime import UTC, datetime

from athena.contract import Action, Check, Finding
from athena.core import distro
from athena.safety import probe

DOMAIN = "system"
STALE_DAYS = 7
MAX_LISTED = 8
# Every backend answers these questions, or says it can't. The names are the same everywhere.
FAST = ("security", "upgrades")
EVERYTHING = (*FAST, "unneeded", "extras", "duplicates")
# Names read from the system are only ever put into a command after this check.
_NAME = re.compile(r"[A-Za-z0-9@._+-]{1,128}")
_EXPIRED = re.compile(r"metadata expired", re.IGNORECASE)
# The checks a report always has a line for, so a backend that can't do one still says so.
ALL_CHECKS = (
    "updates.security",
    "updates.upgrades",
    "packages.unneeded",
    "packages.extras",
    "packages.duplicates",
    "packages.broken",
)
# Gentoo, Void and NixOS aren't read yet. Each gets the command that shows what's waiting there.
_OTHER_SYSTEMS = {
    "gentoo": ("Gentoo", "emerge -puDN @world"),
    "void": ("Void", "xbps-install -un"),
    "nixos": ("NixOS", "nixos-rebuild dry-build"),
}


def _distro(host: dict) -> distro.Distro:
    return distro.parse(f"ID={host.get('os_id', '')}\nID_LIKE={host.get('os_like', '')}")


def name_for(host: dict) -> str:
    """Which backend reads this system, or "" for none.

    Snapshots from before `managers` was stored are read as if the tool were there.
    """
    if host.get("image_based"):
        return ""
    found = _distro(host).family
    present = set(host.get("managers") or ())
    known = "managers" in host

    def has(*programs: str) -> bool:
        return not known or bool(present & set(programs))

    if found == "debian" and has("apt-get"):
        return "apt"
    if found == "fedora" and has("dnf", "dnf5"):
        # Fedora 41 on has dnf5. Older Fedora and RHEL 8 and 9 have only dnf, which is dnf4.
        return "dnf" if not known or "dnf5" in present else "dnf4"
    if found == "arch" and has("pacman"):
        return "pacman"
    if found == "suse" and has("zypper"):
        return "zypper"
    if found == "alpine" and has("apk"):
        return "apk"
    return ""


def unsupported_hint(host: dict) -> str:
    """What to say for a system no backend reads: the command that shows what's waiting."""
    if host.get("image_based"):
        return (
            "This is an image-based system. Its packages come in with rpm-ostree, so check with: "
            "rpm-ostree upgrade --check"
        )
    name, command = _OTHER_SYSTEMS.get(_distro(host).family, ("", ""))
    if command:
        return f"Athena doesn't read {name} packages yet. To see what's waiting, run: {command}"
    return (
        "Athena doesn't know this system's package manager. It reads dnf, apt, pacman, zypper and "
        "apk."
    )


def safe_names(text: str) -> list[str]:
    """Package names from a tool's output, without anything that isn't a plain name."""
    return [name for name in dict.fromkeys(text.split()) if _NAME.fullmatch(name)]


def table(text: str, *columns: str) -> list[dict[str, str]]:
    """Rows of a table that has these column headings, in any order. Other lines are ignored."""
    rows: list[dict[str, str]] = []
    heads: list[str] = []
    for line in text.splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if not heads:
            if all(column in cells for column in columns):
                heads = cells
            continue
        if len(cells) == len(heads):
            rows.append(dict(zip(heads, cells, strict=True)))
    return rows


def expired(text: str) -> bool:
    """zypper skips repositories whose data has expired and still says "No updates found"."""
    return bool(_EXPIRED.search(text))


def ask(manager: str, names: tuple[str, ...]) -> dict:
    """Ask a package manager each of the questions it has from `names`, one after another.

    Run one at a time: these tools lock and read the same databases, and a small machine has little
    memory to spare.
    """
    asked = [name for name in names if (manager, name) in probe.PACKAGE_QUERIES]
    return {name: as_source(probe.run_package(manager, name)) for name in asked}


def as_source(result) -> dict:
    return {
        "argv": list(result.argv),
        "exit_code": result.exit_code,
        "failure": result.failure,
        "stdout": result.stdout,
        "truncated": result.truncated,
    }


def iso(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, UTC).isoformat(timespec="seconds")


def finding(rule, subject, severity, confidence, basis, title, detail, *actions, **extra):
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


def listed(names: list[str]) -> str:
    shown = ", ".join(names[:MAX_LISTED])
    return shown + (f", and {len(names) - MAX_LISTED} more" if len(names) > MAX_LISTED else "")


def age_days(snapshot: dict) -> int | None:
    try:
        then = datetime.fromisoformat(str(snapshot.get("cache_updated")))
        now = datetime.fromisoformat(str(snapshot.get("collected_at")))
    except ValueError:
        return None
    return max(0, (now - then).days)


def stale_finding(age: int | None, refresh: tuple[str, ...], network: bool = True) -> list:
    """Old package data, with the command to refresh it. Athena never refreshes it itself."""
    if age is None or age <= STALE_DAYS:
        return []
    return [
        finding(
            "updates.stale_data",
            "packages:cache",
            "low",
            "certain",
            "The date of the package manager's downloaded data.",
            f"Repository data is {age} days old",
            "So there may be newer updates than Athena can see. Athena doesn't refresh it, "
            "since that uses the network.",
            Action(
                "refresh",
                "To refresh it",
                refresh,
                "system_change",
                needs_root=True,
                needs_network=network,
            ),
        )
    ]


def printed(source: dict | None) -> str:
    """What a program printed. If it then failed partway, the rows it printed are still real."""
    if not source or source.get("failure") == "missing_program":
        return ""
    return source.get("stdout", "")


def usable(source: dict | None, also: tuple[int, ...] = ()) -> bool:
    return bool(source) and (not source.get("failure") or source.get("exit_code") in also)


def not_read(check_id: str, source: dict | None) -> Check:
    failure = (source or {}).get("failure", "")
    if failure == "missing_program":
        return Check(check_id, "unsupported", "missing_program")
    if source is None:
        return Check(check_id, "skipped", "not_asked")
    # "Permission denied" means it couldn't be checked, not that something is wrong.
    return Check(check_id, "failed", failure or "unreadable")


def no_check(check_id: str, reason: str) -> Check:
    """A check this package manager has no way to make, said so rather than left out."""
    return Check(check_id, "unsupported", reason)
