"""Alpine's apk, asked only from the package index already downloaded. Nothing is refreshed.

With no index, apk prints only its column headings and exits 0, which looks like "all up to date".
So the index files are checked first. apk would also fetch the index by itself, so it's always told
not to use the network.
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

CACHE = Path("/var/cache/apk")
_ROW = re.compile(r"^(\S+)\s+<\s+\S+")
_BASIS = "From apk's package index, read without a refresh."
_UPGRADE = ("sudo", "apk", "upgrade")
_REFRESH = ("sudo", "apk", "update")


def _indexes(cache: Path = CACHE) -> list[float]:
    try:
        return [file.stat().st_mtime for file in cache.glob("APKINDEX.*.tar.gz") if file.is_file()]
    except OSError:
        return []


def collect_sources(names: tuple[str, ...]) -> dict:
    sources = ask("apk", names)
    sources["index"] = {
        "argv": [],
        "exit_code": 0,
        "failure": "",
        "stdout": str(len(_indexes())),
    }
    return sources


def cache_updated(cache: Path = CACHE) -> str:
    stamps = _indexes(cache)
    return iso(max(stamps)) if stamps else ""


def _upgrades(text: str) -> list[str]:
    """Each line is `installed-version < available-version`. Keep the part before the version."""
    names = []
    for line in text.splitlines():
        match = _ROW.match(line.strip())
        if match:
            names.append(match[1].rsplit("-", 2)[0])
    return safe_names(" ".join(names))


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    sources = snapshot["sources"]
    findings = []
    checks = [no_check("updates.security", "not_marked")]
    index = sources.get("index")
    source = sources.get("upgrades")
    if index is None:
        checks.append(Check("updates.upgrades", "skipped", "not_asked"))
        return findings, checks
    if index["stdout"] == "0":
        checks.append(Check("updates.upgrades", "failed", "no_package_lists"))
        return findings, checks
    # Rows printed before a failure are real. Only "none" needs the whole answer.
    checks.append(
        Check("updates.upgrades", "ran") if usable(source) else not_read("updates.upgrades", source)
    )
    upgrades = _upgrades(printed(source))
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
    findings += stale_finding(age_days(snapshot), _REFRESH, network=True)
    return findings, checks


def leftovers(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    # apk keeps no list of leftover, unrequired or foreign packages, and no dependency check.
    return [], [
        no_check("packages.unneeded", "not_built_yet"),
        no_check("packages.extras", "not_built_yet"),
        no_check("packages.duplicates", "not_built_yet"),
        no_check("packages.broken", "not_built_yet"),
    ]
