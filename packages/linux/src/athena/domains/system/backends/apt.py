"""Debian's and Ubuntu's apt and dpkg, asked only to simulate, from the lists already downloaded."""

import re
from concurrent.futures import ThreadPoolExecutor
from functools import cmp_to_key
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
    usable,
)
from athena.safety import probe

LISTS_DIR = Path("/var/lib/apt/lists")
UPDATE_STAMP = Path("/var/lib/apt/periodic/update-success-stamp")
_APT_GET = ("apt-get", "-s", "-o", "Debug::NoLocking=1")
COMMANDS = {
    "apt_upgrade": (*_APT_GET, "upgrade"),
    "apt_upgrade_new_pkgs": (*_APT_GET, "--with-new-pkgs", "upgrade"),
    "apt_autoremove": (*_APT_GET, "autoremove"),
    "apt_check": (*_APT_GET, "check"),
    "dpkg_audit": ("dpkg", "--audit"),
}
FAST = ("apt_upgrade", "apt_upgrade_new_pkgs")
_INST = re.compile(r"^Inst (\S+)(?: \[([^\]]*)\])? \(([^)]*)\)", re.M)
_REMV = re.compile(r"^Remv (\S+)", re.M)
_KEPT = re.compile(r"(?:kept back|^Not upgrading)[^:]*:\s*$")
_SECURITY = re.compile(r"Debian-Security|-security\b")
_KERNEL = re.compile(r"linux-image-[0-9]")


def collect_sources(fast: bool = False) -> dict:
    names = FAST if fast else tuple(COMMANDS)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = pool.map(probe.run, (COMMANDS[name] for name in names))
        return {name: as_source(result) for name, result in zip(names, results, strict=True)}


def cache_updated(lists: Path = LISTS_DIR, stamp: Path = UPDATE_STAMP) -> str:
    """When the package lists were last new, from the release files apt downloaded.

    pkgcache.bin is never used: apt rebuilds it without downloading anything.
    """
    times = []
    for pattern in ("*_InRelease", "*_Release"):
        for file in lists.glob(pattern):
            try:
                info = file.stat()
            except OSError:
                continue
            if info.st_size:
                times.append(info.st_mtime)
    if not times:
        try:
            times = [stamp.stat().st_mtime]
        except OSError:
            return ""
    return iso(max(times))


def parse_installs(text: str) -> dict[str, tuple[str, bool]]:
    """Each package apt would install: its current version ("" if new), and if it's a fix."""
    return {
        name: (old, bool(_SECURITY.search(origin))) for name, old, origin in _INST.findall(text)
    }


def parse_kept_back(text: str) -> list[str]:
    names, inside = [], False
    for line in text.splitlines():
        if _KEPT.search(line) and "phasing" not in line:
            inside = True
        elif inside and line.startswith((" ", "\t")):
            names += line.split()
        else:
            inside = False
    return names


def _compare_part(a: str, b: str) -> int:
    """dpkg's ordering of one version part: runs of non-digits and digits, taken in turn."""

    def order(text: str, index: int) -> int:
        if index >= len(text) or text[index] in "0123456789":
            return 0
        if text[index] == "~":
            return -1
        char = text[index]
        return ord(char) if char.isascii() and char.isalpha() else ord(char) + 256

    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            left, right = order(a, i), order(b, j)
            if left != right:
                return -1 if left < right else 1
            i += 1
            j += 1
        start_a, start_b = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        left, right = int(a[start_a:i] or 0), int(b[start_b:j] or 0)
        if left != right:
            return -1 if left < right else 1
    return 0


def _split_version(version: str) -> tuple[int, str, str]:
    epoch, colon, rest = version.partition(":")
    if not colon:
        epoch, rest = "0", version
    upstream, dash, revision = rest.rpartition("-")
    if not dash:
        upstream, revision = rest, ""
    return int(epoch) if epoch.isdigit() else 0, upstream, revision


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1, the way dpkg orders two versions."""
    left, right = _split_version(a), _split_version(b)
    if left[0] != right[0]:
        return -1 if left[0] < right[0] else 1
    return _compare_part(left[1], right[1]) or _compare_part(left[2], right[2])


def parse_kernels(text: str) -> list[tuple[str, str]]:
    """Installed kernels as (release, package version), newest first, from dpkg-query."""
    found = []
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 3 or not fields[0].startswith("ii"):
            continue
        package, version = fields[1].strip(), fields[2].strip()
        if not _KERNEL.match(package) or package.endswith(("-unsigned", "-dbg")) or not version:
            continue
        found.append((package.removeprefix("linux-image-"), version))
    newest_first = cmp_to_key(lambda x, y: compare_versions(y[1], x[1]))
    return sorted(sorted(found), key=newest_first)


def _action(id_, label, *argv, network=True):
    return Action(id_, label, argv, "system_change", needs_root=True, needs_network=network)


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    sources = snapshot["sources"]
    findings, checks = [], []
    age = age_days(snapshot)
    note = (
        " Athena couldn't tell how old they are."
        if age is None
        else f" This is from repository data {age} days old."
    )
    basis = "A simulation by apt-get, from the package lists already downloaded." + note
    plain = sources.get("apt_upgrade")
    wider = sources.get("apt_upgrade_new_pkgs")
    plain_ok, wider_ok = usable(plain), usable(wider)
    installs: dict[str, tuple[str, bool]] = {}
    kept: list[str] = []
    if plain_ok:
        installs |= parse_installs(plain["stdout"])
    if wider_ok:
        installs |= parse_installs(wider["stdout"])
        kept = parse_kept_back(wider["stdout"])
    if plain_ok:
        kept += parse_kept_back(plain["stdout"])
    if plain_ok and wider_ok:
        # What only installs if new packages may come too, which plain apt-get upgrade holds.
        within = parse_installs(plain["stdout"])
        kept += [
            name
            for name, (old, _fix) in parse_installs(wider["stdout"]).items()
            if old and name not in within
        ]
    kept = sorted(set(kept))
    fixes = sorted(name for name, (_old, fix) in installs.items() if fix)
    held = (
        f" {len(kept)} packages are held back, and Athena couldn't tell for all of them whether "
        "newer versions fix security problems."
        if kept
        else ""
    )
    if fixes:
        checks.append(Check("updates.security", "ran"))
        findings.append(
            finding(
                "updates.security",
                "packages:security",
                "medium",
                "certain",
                basis,
                f"{len(fixes)} security update{'s' if len(fixes) != 1 else ''} waiting",
                f"These fix known security problems: {listed(fixes)}.",
                _action("upgrade", "To install them", "sudo", "apt", "upgrade"),
                evidence=(
                    Evidence(
                        "apt_upgrade_new_pkgs" if wider_ok else "apt_upgrade",
                        "metric",
                        "security_updates",
                        len(fixes),
                    ),
                ),
            )
        )
    elif wider_ok:
        checks.append(Check("updates.security", "ran"))
        findings.append(
            finding(
                "updates.no_security",
                "packages:security",
                "info",
                "possible" if age is None or kept else "likely",
                basis,
                "No security updates are waiting",
                "That's as of when your package lists were last refreshed." + held,
                *(
                    (_action("refresh", "To refresh them", "sudo", "apt", "update"),)
                    if age is None
                    else ()
                ),
            )
        )
    else:
        checks.append(not_read("updates.security", wider))
    if plain_ok or wider_ok:
        checks.append(Check("updates.upgrades", "ran"))
        upgrades = sorted(name for name, (old, _fix) in installs.items() if old)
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
                    _action("upgrade", "To install them", "sudo", "apt", "upgrade"),
                )
            )
        if kept:
            findings.append(
                finding(
                    "updates.kept_back",
                    "packages:kept-back",
                    "low",
                    "certain",
                    basis,
                    f"{len(kept)} packages are kept back",
                    f"{listed(kept)}. A simple apt-get upgrade leaves these, because they need "
                    "other packages installed or removed, or are on hold. 'apt upgrade' can "
                    "install new ones. Read what it lists before you agree.",
                    _action("upgrade", "To review them", "sudo", "apt", "upgrade"),
                )
            )
    else:
        checks.append(not_read("updates.upgrades", plain))
    if age is not None and age > STALE_DAYS:
        findings.append(
            finding(
                "updates.stale_data",
                "packages:cache",
                "low",
                "certain",
                "The date of apt's downloaded release files.",
                f"Repository data is {age} days old",
                "So there may be newer updates than Athena can see. Athena doesn't refresh it, "
                "since that uses the network.",
                _action("refresh", "To refresh it", "sudo", "apt", "update"),
            )
        )
    return findings, checks


def _package_lines(text: str) -> list[str]:
    """The names on apt's and dpkg's indented problem lines."""
    return list(
        dict.fromkeys(
            line.split()[0].rstrip(":")
            for line in text.splitlines()
            if line.startswith(" ") and line.strip()
        )
    )


def leftovers(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    sources = snapshot["sources"]
    findings, checks = [], []
    basis = "From apt and dpkg, simulating only."
    source = sources.get("apt_autoremove")
    if usable(source):
        checks.append(Check("packages.unneeded", "ran"))
        names = _REMV.findall(source["stdout"])
        if names:
            findings.append(
                finding(
                    "packages.unneeded",
                    "packages:unneeded",
                    "info",
                    "possible",
                    "apt only knows nothing depends on these. It can't know whether you use them.",
                    f"{len(names)} packages may no longer be needed",
                    f"Nothing installed depends on them, and they weren't installed on purpose: "
                    f"{listed(names)}. You could still be using one directly, so read what apt "
                    "lists before saying yes.",
                    _action(
                        "remove",
                        "To review and remove them. It asks first",
                        "sudo",
                        "apt",
                        "autoremove",
                        network=False,
                    ),
                )
            )
    else:
        checks.append(not_read("packages.unneeded", source))
    checks.append(Check("packages.extras", "skipped", "not_built_yet"))
    check, audit = sources.get("apt_check"), sources.get("dpkg_audit")
    if check is None and audit is None:
        checks.append(Check("packages.broken", "skipped", "not_asked"))
        return findings, checks
    problems = []
    # dpkg --audit prints only when something is wrong, whatever it exits with.
    audit_found = bool(audit) and bool(audit.get("stdout", "").strip())
    if audit_found:
        problems += _package_lines(audit["stdout"]) or ["see: dpkg --audit"]
    unmet = (
        bool(check)
        and check.get("failure") in ("failed", "permission_denied")
        and "unmet dependencies" in check.get("stdout", "")
    )
    if unmet:
        after = check["stdout"].split("unmet dependencies", 1)[1]
        problems += _package_lines(after) or ["see: apt-get check"]
    if audit_found or unmet:
        checks.append(Check("packages.broken", "ran"))
        findings.append(
            finding(
                "packages.broken",
                "packages:broken",
                "high",
                "certain",
                basis,
                "Some packages are broken or only half installed",
                f"Programs may fail to start, and updates may refuse to run: "
                f"{listed(list(dict.fromkeys(problems)))}. Finish setting them up first, then "
                "repair dependencies if it still complains.",
                _action(
                    "configure",
                    "To finish setting up",
                    "sudo",
                    "dpkg",
                    "--configure",
                    "-a",
                    network=False,
                ),
                _action(
                    "repair",
                    "To repair dependencies",
                    "sudo",
                    "apt",
                    "--fix-broken",
                    "install",
                ),
            )
        )
    elif usable(check) and usable(audit):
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
    else:
        checks.append(not_read("packages.broken", check if not usable(check) else audit))
    return findings, checks
