"""What changed on this machine, newest first, and what changed just before a service failed.

collect() reads package history, settings files' names and times, restarts and failed units into a
snapshot. report() is a pure function of it. No settings file is ever opened, and saved networks are
counted without their names.
"""

import gzip
import json
import os
import re
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from athena import contract
from athena.contract import Action, Check, Evidence, Finding, Report
from athena.core.redact import redact_secrets
from athena.core.sanitize import agent_clean
from athena.domains.system import host as system_host
from athena.domains.system import journal
from athena.safety import probe

SNAPSHOT_SCHEMA = "athena.snapshot/0"
DOMAIN = "system"
DAY = 86_400
MAX_DAYS = 90
# How long before a failure a change still counts as "just before".
BEFORE_FAILURE = DAY
# A unit failing this soon after a restart may be the first to meet what changed before it.
EARLY_IN_BOOT = 600
GROUP_GAP = 600  # Files or entries this close together are shown as one change.
# A package's scripts may still be writing a little after the package manager notes the end.
UPDATE_SLACK = 120
MAX_TRANSACTIONS = 40
MAX_PACKAGES = 3_000
MAX_FILES = 500
MAX_EVENTS = 40
MAX_UNITS = 12
MAX_LISTED = 8
MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_SCANNED = 50_000
SETTINGS = (
    Path("/etc"),
    Path("/usr/local/bin"),
    Path("/usr/local/sbin"),
    Path("/usr/local/lib/systemd"),
)
# Files the system rewrites by itself, which say nothing about what someone changed.
_ROUTINE = re.compile(
    r"/etc/(?:ld\.so\.cache|\.updated|adjtime|mtab|printcap|resolv\.conf|aliases\.db"
    r"|cups/(?:subscriptions|printers)\.conf.*|\.pwd\.lock)|.*(?:~|\.sw[a-p]|\.lock)"
    r"|/etc/(?:passwd|shadow|group|gshadow|subuid|subgid)-"
)
# A saved network's file is named after it, and Athena keeps no Wi-Fi history.
_NETWORKS = (
    "/etc/NetworkManager/system-connections",
    "/etc/wpa_supplicant",
    "/etc/netctl",
    "/etc/iwd",
)
NETWORKS_SHOWN = "a saved network (its name isn't read)"
_WANTS = re.compile(r"/systemd/(?:system|user)/[^/]+\.(?:wants|requires|upholds)/([^/]+)$")
_OWN_UNIT = re.compile(r"/systemd/(?:system|user)/([^/]+)$")
_SESSION_ID = re.compile(r"@[0-9a-f]{32}(?=\.)")
# Listed first when an update touched many packages, since most of a system rests on them.
_NOTABLE = re.compile(
    r"(?:kernel(?:-core)?|linux(?:-image.*|-lts|-zen)?|systemd|glibc|libc6|openssl(?:-libs)?|openssh"
    r"(?:-server)?|dbus(?:-broker)?|NetworkManager|network-manager|mesa.*|nvidia.*|akmod-.*|grub2?"
    r"(?:-common)?|dracut|selinux-policy|polkit|pam|sudo|firewalld|docker.*|podman|postgresql.*)"
)
_DPKG_LINE = re.compile(
    r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)"
)
_APT_FIELD = re.compile(r"(Start-Date|End-Date|Commandline): *(.*)")
_PACMAN_LINE = re.compile(r"\[([^\]]+)\] \[(ALPM|PACMAN)\] (.*)")
_PACMAN_ACTION = re.compile(r"(installed|upgraded|downgraded|reinstalled|removed) (\S+) \((.*)\)")
_ACTIONS = {
    "install": "installed",
    "upgrade": "upgraded",
    "downgrade": "downgraded",
    "reinstall": "reinstalled",
    "remove": "removed",
    "purge": "removed",
}
_ORDER = ("upgraded", "installed", "removed", "downgraded", "reinstalled")
_FIRST = -(10**12)  # Above the timeline, whose order is by time.
_BOOT_ID = re.compile(r"[0-9a-f]{32}")


def parse_period(text: str) -> int:
    """Seconds in a period like 12h, 7d or 2w. At most 90 days."""
    match = re.fullmatch(r"([1-9]\d{0,3})([hdw])", text.strip().lower())
    seconds = int(match[1]) * {"h": 3600, "d": DAY, "w": 7 * DAY}[match[2]] if match else 0
    if not seconds or seconds > MAX_DAYS * DAY:
        raise ValueError(f"Give a period up to {MAX_DAYS} days, like 12h, 7d or 2w.")
    return seconds


def _clean(text: object, limit: int = 200) -> str:
    return " ".join(agent_clean(str(text or ""), limit).split())


def _int(value: object) -> int:
    return int(value) if isinstance(value, int | float) and not isinstance(value, bool) else 0


def _local(at: float) -> str:
    """The time on this machine's own clock, which is how a person remembers it."""
    return datetime.fromtimestamp(at).strftime("%Y-%m-%d %H:%M")


def _from_local(text: str) -> int:
    """dpkg and apt write local time, without saying so."""
    try:
        return int(datetime.strptime(" ".join(text.split()), "%Y-%m-%d %H:%M:%S").timestamp())
    except (ValueError, OverflowError, OSError):
        return 0


# Package history.


def _transaction(manager: str, start: int, end: int, command: str, packages: list[dict]) -> dict:
    return {
        "manager": manager,
        "at": start,
        "end": max(start, end),
        "command": _clean(redact_secrets(command), 160),
        "packages": packages,
        "ok": True,
    }


def split_nevra(nevra: str) -> tuple[str, str]:
    """Name and version of `name-epoch:version-release.arch`."""
    parts = nevra.rsplit(".", 1)[0].rsplit("-", 2)
    if len(parts) != 3:
        return nevra, ""
    return parts[0], f"{parts[1].removeprefix('0:')}-{parts[2]}"


def parse_dnf(text: str) -> list[dict]:
    """`dnf history info ... --json`, without who ran it."""
    try:
        rows = json.loads(text)
    except (ValueError, RecursionError):
        return []
    found = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        old: dict[str, str] = {}
        new: dict[str, tuple[str, str]] = {}
        for item in row.get("packages") or []:
            if not isinstance(item, dict):
                continue
            name, version = split_nevra(str(item.get("nevra", "")))
            action = str(item.get("action", "")).lower()
            if action == "replaced":
                old[name] = version
            elif action in _ACTIONS:
                new[name] = (_ACTIONS[action], version)
        packages = [
            {"name": name, "action": action, "old": old.get(name, ""), "new": version}
            if action != "removed"
            else {"name": name, "action": action, "old": version, "new": ""}
            for name, (action, version) in new.items()
        ]
        entry = _transaction(
            "dnf",
            _int(row.get("start_time")),
            _int(row.get("end_time")),
            str(row.get("description") or ""),
            packages[:MAX_PACKAGES],
        )
        entry["id"] = _int(row.get("id"))
        entry["ok"] = str(row.get("status", "Ok")).lower() == "ok"
        found.append(entry)
    return found


def parse_apt(history: str, dpkg: str) -> list[dict]:
    """dpkg.log says what changed. apt's history says which command did it, if apt did."""
    commands = []
    for stanza in history.split("\n\n"):
        fields = dict(_APT_FIELD.findall(stanza))
        start = _from_local(fields.get("Start-Date", ""))
        if start:
            end = _from_local(fields.get("End-Date", "")) or start
            commands.append((start, end, fields.get("Commandline", "")))
    grouped: dict[tuple, list[tuple[int, dict]]] = {}
    done: dict[tuple, set[tuple[str, str]]] = {}
    last, loose = 0, 0
    for stamp, action, name, old, new in _DPKG_LINE.findall(dpkg):
        at = _from_local(stamp)
        if not at:
            continue
        key = next((c for c in commands if c[0] - 2 <= at <= c[1] + 2), None)
        if key is None:
            if at - last > GROUP_GAP:
                loose = at
            last = at
            key = (loose, 0, "")
        package = {
            "name": name.partition(":")[0],
            "action": _ACTIONS[action],
            "old": "" if old == "<none>" else old,
            "new": "" if new == "<none>" or action in ("remove", "purge") else new,
        }
        rows = grouped.setdefault(key, [])
        # A package may be logged twice, such as a removal and then a purge.
        seen = done.setdefault(key, set())
        if (package["name"], package["action"]) not in seen:
            seen.add((package["name"], package["action"]))
            rows.append((at, package))
    return [
        _transaction(
            "apt" if key[1] else "dpkg",
            key[0],
            key[1] or rows[-1][0],
            key[2],
            [package for _, package in rows][:MAX_PACKAGES],
        )
        for key, rows in grouped.items()
    ]


def parse_pacman(text: str) -> list[dict]:
    found: list[dict] = []
    command = ""
    current: dict | None = None
    for stamp, source, message in _PACMAN_LINE.findall(text):
        try:
            moment = datetime.fromisoformat(stamp)
            at = int(moment.timestamp())
        except (ValueError, OverflowError, OSError):
            continue
        if source == "PACMAN":
            if message.startswith("Running '"):
                command = message.removeprefix("Running '").rstrip("'")
        elif message == "transaction started":
            current = _transaction("pacman", at, at, command, [])
            found.append(current)
        elif message.startswith("transaction "):
            if current:
                current["end"] = at
                current["ok"] = message == "transaction completed"
            current = None
        elif match := _PACMAN_ACTION.fullmatch(message):
            action, name, versions = match.groups()
            old, arrow, new = versions.partition(" -> ")
            if not arrow:
                old, new = (old, "") if action == "removed" else ("", old)
            if current is None:
                current = _transaction("pacman", at, at, command, [])
                found.append(current)
            current["packages"].append({"name": name, "action": action, "old": old, "new": new})
    return [row for row in found if row["packages"] or not row["ok"]]


def parse_rpm(text: str) -> list[dict]:
    """Install times of what's there now, when nothing keeps a history. Removals don't show."""
    rows = sorted(
        (int(stamp), name)
        for stamp, _, name in (line.partition(" ") for line in text.splitlines())
        if stamp.isdecimal() and name
    )
    found: list[dict] = []
    for at, name in rows:
        if not found or at - found[-1]["end"] > GROUP_GAP:
            found.append(_transaction("rpm", at, at, "", []))
        found[-1]["end"] = at
        found[-1]["packages"].append(
            {"name": name, "action": "installed or upgraded", "old": "", "new": ""}
        )
    return found


def parse_flatpak(text: str, now: int) -> list[dict]:
    """`flatpak history` gives no year, so each time is the latest one that isn't in the future."""
    year = datetime.fromtimestamp(now, UTC).year
    found: list[dict] = []
    for line in text.splitlines():
        stamp, _, rest = line.partition("\t")
        change, _, app = rest.partition("\t")
        action = {
            "deploy install": "installed",
            "deploy update": "upgraded",
            "uninstall": "removed",
        }.get(change.strip())
        if not action or not app.strip():
            continue
        at = 0
        for guess in (year, year - 1):
            try:
                moment = datetime.strptime(f"{guess} {stamp.strip()}", "%Y %b %d %H:%M:%S")
            except ValueError:
                continue
            at = int(moment.replace(tzinfo=UTC).timestamp())
            if at <= now + 60:
                break
            at = 0
        if not at:
            continue
        if not found or not 0 <= at - found[-1]["end"] <= GROUP_GAP:
            found.append(_transaction("flatpak", at, at, "", []))
        found[-1]["end"] = at
        found[-1]["packages"].append({"name": app.strip(), "action": action, "old": "", "new": ""})
    return found


def _read_log(path: Path) -> str | None:
    """A package log, or None if it can't be read. Rotated ones may be compressed."""
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rb") as file:
            return file.read(MAX_LOG_BYTES).decode("utf-8", "replace")
    except (OSError, EOFError):
        return None


def _read_logs(path: Path) -> tuple[str, str]:
    """Oldest first, and why it failed if the current one can't be read."""
    newest = _read_log(path)
    if newest is None:
        return "", "permission_denied" if path.exists() else "missing"
    older = []
    for number in (4, 3, 2, 1):
        for name in (f"{path.name}.{number}.gz", f"{path.name}.{number}"):
            older.append(_read_log(path.with_name(name)) or "")
    return "\n".join([*older, newest]), ""


def read_packages(since: int, now: int, root: Path = Path("/var/log")) -> dict:
    """Every package manager that keeps a history here, and what couldn't be read."""
    found: list[dict] = []
    recorded: list[str] = []
    failures: list[str] = []
    listed = probe.dnf_history()
    if listed.ok:
        rows = _json_rows(listed.stdout)
        recorded.append("dnf")
        wanted = [_int(r.get("id")) for r in rows if _int(r.get("end_time")) >= since]
        wanted = sorted(wanted, reverse=True)
        if wanted:
            info = probe.dnf_history(wanted[:MAX_TRANSACTIONS])
            parsed = parse_dnf(info.stdout) if info.ok else []
            if not parsed:
                failures.append(info.failure or "unreadable")
            found += parsed
        if len(wanted) > MAX_TRANSACTIONS:
            failures.append("transaction_limit")
    dpkg, dpkg_failure = _read_logs(root / "dpkg.log")
    if not dpkg_failure:
        history, _ = _read_logs(root / "apt" / "history.log")
        recorded.append("apt")
        found += parse_apt(history, dpkg)
    elif dpkg_failure != "missing":
        failures.append(dpkg_failure)
    pacman = _read_log(root / "pacman.log")
    if pacman is not None:
        recorded.append("pacman")
        found += parse_pacman(pacman)
    if not recorded:
        rpm = probe.run(probe.RPM_INSTALL_TIMES_ARGV)
        rows = parse_rpm(rpm.stdout) if rpm.ok else []
        if rows:
            recorded.append("rpm")
            found += rows
        elif not failures:
            failures.append("no_package_history" if rpm.failure == "missing_program" else "failed")
    flatpak = probe.run(probe.FLATPAK_HISTORY_ARGV)
    if flatpak.ok:
        recorded.append("flatpak")
        found += parse_flatpak(flatpak.stdout, now)
    found = [row for row in found if row["end"] >= since and row["at"] <= now + 60]
    found.sort(key=lambda row: (row["at"], row["manager"]))
    return {"recorded": recorded, "failures": failures, "transactions": found}


def _json_rows(text: str) -> list[dict]:
    try:
        rows = json.loads(text)
    except (ValueError, RecursionError):
        return []
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


# Settings files.


def read_settings(since: int, roots: Iterable[Path] = SETTINGS, home: Path | None = None) -> dict:
    """Names and times of what changed. Files aren't opened, and links aren't followed."""
    home = Path.home() if home is None else home
    files: list[dict] = []
    unreadable: list[str] = []
    scanned = 0
    places = [*roots, home / ".config/systemd/user"]

    def failed(error: OSError) -> None:
        if not isinstance(error, FileNotFoundError):
            unreadable.append(str(error.filename))

    for place in places:
        for folder, folders, names in os.walk(place, onerror=failed):
            links = [name for name in folders if os.path.islink(os.path.join(folder, name))]
            for name in [*names, *links]:
                scanned += 1
                path = os.path.join(folder, name)
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                if info.st_ctime < since or _ROUTINE.fullmatch(path):
                    continue
                row = {
                    "path": path,
                    "at": int(info.st_ctime),
                    # An old file with a new change time was put here, or had its owner or
                    # permissions changed.
                    "edited": info.st_ctime - info.st_mtime <= 60,
                }
                if path.startswith(_NETWORKS):
                    row["path"] = NETWORKS_SHOWN
                elif path.startswith(f"{home}/"):
                    row["path"] = "~" + path.removeprefix(str(home))
                if "/systemd/" in path and os.path.islink(path):
                    try:
                        row["masked"] = os.readlink(path) == "/dev/null"
                    except OSError:
                        pass
                files.append(row)
            if scanned > MAX_SCANNED:
                break
    files.sort(key=lambda row: (-row["at"], row["path"]))
    return {
        "files": files,
        "left_out": 0,
        "unreadable": len(unreadable),
        "complete": scanned <= MAX_SCANNED,
    }


def _update_at(at: int, updates: list[dict]) -> int | None:
    """Which update was running at this moment. Flatpak's never write settings files."""
    for number, row in enumerate(updates):
        if row["manager"] != "flatpak" and row["at"] - 5 <= at <= row["end"] + UPDATE_SLACK:
            return number
    return None


def without_package_files(files: list[dict], updates: list[dict]) -> list[dict]:
    """Drop files an update only put in place, which its package list already covers.

    Their contents are older than the update. What the update wrote itself is newer, and is kept.
    """
    return [f for f in files if f["edited"] or _update_at(f["at"], updates) is None]


# Restarts.


def parse_boots(text: str) -> list[dict]:
    return [
        {
            "id": str(row["boot_id"]),
            "at": _int(row.get("first_entry")) // 1_000_000,
            "end": _int(row.get("last_entry")) // 1_000_000,
        }
        for row in _json_rows(text)
        if _BOOT_ID.fullmatch(str(row.get("boot_id", ""))) and _int(row.get("first_entry")) > 0
    ]


def ended_cleanly(text: str) -> bool | None:
    """Whether a boot's last lines show a shutdown. None if there are no lines to judge."""
    rows = journal.entries(text, False)
    if not rows:
        return None
    for row in rows:
        name = journal.field_text(row.get("SYSLOG_IDENTIFIER"))
        message = journal.field_text(row.get("MESSAGE"))
        if name == "systemd-shutdown" or (
            name == "systemd-journald" and message.startswith("Journal stopped")
        ):
            return True
        if name == "systemd" and re.match(
            r"Shutting down\.|Reached target .*(?:Power-Off|Reboot|Halt|Shutdown|poweroff|reboot)",
            message,
        ):
            return True
    return False


def read_boots(since: int, log_reader: bool, stat: Path = Path("/proc/stat")) -> dict:
    """Every boot, for an account that can read the system's log. Otherwise only this one."""
    if log_reader:
        listed = probe.run(probe.BOOTS_ARGV)
        boots = parse_boots(listed.stdout) if listed.ok else []
        if boots:
            # One before the period stays, since what changed in it took effect in the next.
            kept = [b for b in boots if b["end"] >= since]
            kept = boots[max(0, len(boots) - len(kept) - 1) :]
            for boot in kept[:-1][-MAX_UNITS:]:
                if boot["end"] >= since:
                    last = probe.boot_last_lines(boot["id"])
                    boot["clean"] = ended_cleanly(last.stdout) if last.ok else None
            return {"boots": kept, "failure": ""}
        failure = listed.failure or "unreadable"
    else:
        failure = "cannot_read_logs"
    try:
        text = stat.read_text(encoding="ascii", errors="replace")
    except OSError:
        text = ""
    match = re.search(r"^btime (\d+)$", text, re.MULTILINE)
    boots = [{"id": "", "at": int(match[1]), "end": 0}] if match else []
    return {"boots": boots, "failure": failure}


# Failed units.


def parse_failed(text: str) -> list[dict]:
    """Failed units with when they failed. Asked for in UTC, so the zone is always the same."""
    found = []
    for block in text.split("\n\n"):
        row = dict(line.partition("=")[::2] for line in block.splitlines() if "=" in line)
        if row.get("ActiveState") != "failed" or not row.get("Id"):
            continue
        try:
            moment = datetime.strptime(
                row.get("StateChangeTimestamp", ""), "%a %Y-%m-%d %H:%M:%S UTC"
            )
            at = int(moment.replace(tzinfo=UTC).timestamp())
        except ValueError:
            at = 0
        found.append({"unit": row["Id"], "at": at, "file": row.get("FragmentPath", "")})
    return found


def read_failed() -> dict:
    found: dict[str, dict] = {}
    for scope, argv in (
        ("system", probe.SYSTEM_FAILED_SHOW_ARGV),
        ("user", probe.USER_FAILED_SHOW_ARGV),
    ):
        result = probe.run(argv)
        rows = parse_failed(result.stdout) if result.ok else []
        for row in rows[:MAX_UNITS]:
            row["owner"] = _clean(probe.unit_file_owner(row["file"]), 100)
        found[scope] = {"failure": result.failure, "units": rows}
    return found


def collect(period: int = 7 * DAY) -> dict:
    """Read the system. This is the only part that touches it."""
    now = int(time.time())
    since = now - period
    log_reader = journal.is_log_reader()
    # Changes before the period still matter to a unit that failed early in it.
    earlier = since - BEFORE_FAILURE
    with ThreadPoolExecutor(max_workers=4) as pool:
        packages = pool.submit(read_packages, earlier, now)
        settings = pool.submit(read_settings, earlier)
        boots = pool.submit(read_boots, earlier, log_reader)
        failed = pool.submit(read_failed)
    data = {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "changes",
        "collected_at": datetime.fromtimestamp(now, UTC).isoformat(timespec="seconds"),
        "host": system_host.describe(),
        "since": since,
        "until": now,
        "since_local": _local(since),
        "packages": packages.result(),
        "settings": settings.result(),
        "boots": boots.result(),
        "failed": failed.result(),
    }
    updates, settings = data["packages"]["transactions"], data["settings"]
    files = without_package_files(settings["files"], updates)
    settings["files"] = files[:MAX_FILES]
    settings["left_out"] = max(0, len(files) - MAX_FILES)
    rows = [*data["packages"]["transactions"], *data["settings"]["files"], *data["boots"]["boots"]]
    for scope in data["failed"].values():
        rows += scope["units"]
    for row in rows:
        row["local"] = _local(row["at"]) if row["at"] else ""
        if row.get("end"):
            row["end_local"] = _local(row["end"])
    return data


class BadSnapshot(ValueError):
    """A saved snapshot can't be used."""


def _rows(holder: object, name: str, text: tuple[str, ...]) -> list[dict]:
    rows = holder.get(name) if isinstance(holder, dict) else None
    good = isinstance(rows, list) and all(
        isinstance(row, dict)
        and type(row.get("at")) is int
        and type(row.get("end", 0)) is int
        and all(isinstance(row.get(key), str) for key in text)
        for row in rows
    )
    if not good:
        raise BadSnapshot("This snapshot's list of changes is damaged.")
    return rows


def check_snapshot(data: object) -> dict:
    """A snapshot from a file could hold anything, so its shape is checked before it's used."""
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot("This isn't an Athena snapshot of changes.")
    if data.get("kind") != "changes" or not isinstance(data.get("host"), dict):
        raise BadSnapshot("This snapshot isn't of changes.")
    if type(data.get("since")) is not int or type(data.get("until")) is not int:
        raise BadSnapshot("This snapshot doesn't say which period it covers.")
    for row in _rows(data.get("packages"), "transactions", ("manager", "command", "local")):
        packages = row.get("packages")
        if not isinstance(packages, list) or not all(
            isinstance(p, dict)
            and all(isinstance(p.get(key), str) for key in ("name", "action", "old", "new"))
            for p in packages
        ):
            raise BadSnapshot("This snapshot's package list is damaged.")
    for name in ("recorded", "failures"):
        values = data["packages"].get(name)
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise BadSnapshot("This snapshot's package list is damaged.")
    _rows(data.get("settings"), "files", ("path", "local"))
    _rows(data.get("boots"), "boots", ("local",))
    failed = data.get("failed")
    for scope in ("system", "user"):
        if not isinstance(failed, dict) or not isinstance(failed.get(scope), dict):
            raise BadSnapshot("This snapshot is missing its failed units.")
        _rows(failed[scope], "units", ("unit", "local", "owner"))
    return data


# Judging. Nothing below reads anything but the snapshot.


def _count(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def _listed(items: list[str], limit: int = MAX_LISTED) -> str:
    shown = ", ".join(items[:limit])
    return f"{shown}, and {len(items) - limit} more" if len(items) > limit else shown


def _package_words(package: dict) -> str:
    name, old, new = (_clean(package[key], 80) for key in ("name", "old", "new"))
    if old and new:
        return f"{name} {old} to {new}"
    return f"{name} {new or old}".strip()


def _package_title(row: dict) -> str:
    counts: dict[str, int] = {}
    for package in row["packages"]:
        counts[package["action"]] = counts.get(package["action"], 0) + 1
    known = [action for action in _ORDER if action in counts]
    parts = [f"{a} {counts[a]}" for a in [*known, *sorted(set(counts) - set(known))]]
    if len(parts) > 1:
        parts[-2:] = [f"{parts[-2]} and {parts[-1]}"]
    total = sum(counts.values())
    words = _clean(", ".join(parts), 120) or "changed 0"
    noun = "app" if row["manager"] == "flatpak" else "package"
    title = f"{_clean(row['manager'], 20)} {words} {noun if total == 1 else noun + 's'}"
    return title if row.get("ok", True) else f"{title}, and didn't finish properly"


def _file_words(row: dict) -> str:
    path = _clean(row["path"], 200)
    if row.get("masked"):
        return f"{path.rsplit('/', 1)[-1]} masked, so it can't start"
    if match := _WANTS.search(path):
        return f"{match[1]} set to start by itself"
    return path if row.get("edited", True) else f"{path} (moved here, or permissions changed)"


def _file_events(files: list[dict], updates: list[dict]) -> tuple[list[dict], dict[int, list]]:
    """Files an update wrote go with that update. The rest are grouped by time."""
    written: dict[int, list[dict]] = {}
    events: list[dict] = []
    for row in sorted(files, key=lambda r: (r["at"], r["path"])):
        owner = _update_at(row["at"], updates)
        if owner is not None:
            written.setdefault(owner, []).append(row)
        elif events and row["at"] - events[-1]["end"] <= GROUP_GAP:
            events[-1]["files"].append(row)
            events[-1]["end"] = row["at"]
        else:
            events.append(
                {"at": row["at"], "end": row["at"], "local": row["local"], "files": [row]}
            )
    return events, written


def _events(snapshot: dict) -> list[dict]:
    """Everything that happened, oldest first, each with a title, details and what to match."""
    updates = snapshot["packages"]["transactions"]
    groups, written = _file_events(snapshot["settings"]["files"], updates)
    found = []
    for number, row in enumerate(updates):
        packages = sorted(
            row["packages"], key=lambda p: (not _NOTABLE.fullmatch(p["name"]), p["name"])
        )
        detail = f"{_listed([_package_words(p) for p in packages])}."
        if row["command"]:
            detail += f"\nRan: {_clean(row['command'], 160)}"
        touched = written.get(number, [])
        if touched:
            paths = list(dict.fromkeys(_file_words(f) for f in touched))
            detail += f"\nSettings written at the same time: {_listed(paths, 5)}."
        action = ()
        if row["manager"] == "dnf" and type(row.get("id")) is int and row["id"] > 0:
            argv = ("dnf", "history", "info", str(row["id"]))
            action = (Action("see", "See every package in it", argv),)
        found.append(
            {
                "kind": "packages",
                "row": row,
                "title": _package_title(row),
                "detail": detail,
                "names": [p["name"] for p in row["packages"]],
                "files": [f["path"] for f in touched],
                "actions": action,
                "count": len(row["packages"]),
            }
        )
    for group in groups:
        paths = list(dict.fromkeys(_file_words(f) for f in group["files"]))
        alone = len(paths) == 1
        found.append(
            {
                "kind": "settings",
                "row": group,
                "title": f"settings changed: {paths[0]}"
                if alone
                else f"{len(paths)} settings files changed",
                "detail": "" if alone else f"{_listed(paths, 12)}.",
                "names": [],
                "files": [f["path"] for f in group["files"]],
                "actions": (),
                "count": len(group["files"]),
            }
        )
    found.sort(key=lambda e: (e["row"]["at"], e["kind"], e["title"]))
    return found


def unit_words(unit: str) -> set[str]:
    """What a unit's package or settings are likely called: nginx for nginx.service."""
    stem = re.sub(r"\.[a-z]+$", "", unit)
    stem = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m[1], 16)), stem).partition("@")[0]
    stem = stem.removeprefix("app-").lower()
    return {word for word in (stem, stem.removesuffix("d")) if len(word) >= 3}


def _about(event: dict, unit: dict) -> str:
    """The part of a change that's about this unit, or nothing."""
    name = unit["unit"]
    words = unit_words(name)
    for package in event["names"]:
        low = package.lower()
        if package == unit["owner"] or any(
            low == word or low.startswith(f"{word}-") for word in words
        ):
            return _clean(package, 100)
    for path in event["files"]:
        owned = _OWN_UNIT.search(path) or _WANTS.search(path)
        if (owned and owned[1] == name) or f"/{name}.d/" in path:
            return _clean(path, 200)
        parts = re.split(r"[/.]", path.lower())
        if any(word in parts for word in words):
            return _clean(path, 200)
    return ""


def _window(at: int, boots: list[dict]) -> tuple[int, bool]:
    """From when a change could matter to a failure, and whether a restart widened it."""
    start = at - BEFORE_FAILURE
    for number, boot in enumerate(boots):
        following = boots[number + 1]["at"] if number + 1 < len(boots) else None
        if boot["at"] <= at and (following is None or at < following):
            if number and at - boot["at"] <= EARLY_IN_BOOT and boots[number - 1]["at"] < start:
                return boots[number - 1]["at"], True
    return start, False


def _excerpt(name: str, text: str) -> Evidence:
    return Evidence("changes", "excerpt", name, text=text, trust="external")


def _failures(snapshot: dict, events: list[dict], complete: bool) -> list[Finding]:
    found = []
    boots = snapshot["boots"]["boots"]
    grouped: dict[tuple[str, str], list[dict]] = {}
    for scope in ("system", "user"):
        for unit in snapshot["failed"][scope]["units"]:
            key = (scope, _SESSION_ID.sub("", unit["unit"]))
            grouped.setdefault(key, []).append(unit)
    earliest = snapshot["since"] - BEFORE_FAILURE
    for (scope, shown), units in grouped.items():
        unit = min(units, key=lambda u: (u["at"], u["unit"]))
        name = _clean(shown, 200)
        title_name = name if scope == "system" else f"{name} (yours)"
        command = ("athena", "system", "services")
        why = (Action("see", "See why it failed", command),)
        evidence = [
            _excerpt("unit", name),
            Evidence("changes", "metric", "failed_at", unit["at"]),
        ]
        if not unit["at"]:
            title = f"{title_name} failed, and systemd doesn't say when"
            detail = "So Athena can't tell what changed before it."
            severity = "info"
        elif unit["at"] < snapshot["since"]:
            days = min(MAX_DAYS, (snapshot["until"] - unit["at"]) // DAY + 2)
            title = f"{title_name} failed on {unit['local']}, before this period"
            detail = "What changed before it isn't shown here."
            severity = "info"
            argv = ("athena", "system", "changes", "--since", f"{days}d")
            why = (Action("look", "Look back far enough", argv), *why)
        else:
            start, restarted = _window(unit["at"], boots)
            before = [e for e in events if start <= e["row"]["at"] <= unit["at"]]
            about = [(e, part) for e in before if (part := _about(e, unit))]
            span = "since the start before last" if restarted else "in the 24 hours before"
            severity = "low" if about else "info"
            if about:
                event, part = about[-1]
                title = f"{title_name} failed on {unit['local']}, after a change to {part}"
                detail = (
                    f"{event['row']['local']}: {event['title']}.\n"
                    "It came first and is about the same program. That doesn't prove it's the "
                    "cause, but look there first."
                )
                others = len(before) - 1
                if others:
                    detail += f"\n{_count(others, 'other change')} {span}."
                why = (*why, *event["actions"])
            elif before:
                title = f"{title_name} failed on {unit['local']}"
                recent = [f"{e['row']['local']} {e['title']}" for e in reversed(before)]
                detail = (
                    f"Nothing that changed {span} is clearly about it. What did change, newest "
                    f"first: {_listed(recent, 4)}."
                )
            else:
                title = f"{title_name} failed on {unit['local']}"
                detail = f"No change is recorded {span}."
                if not complete:
                    detail += " Not everything could be read, so there may have been one."
            if restarted and start < earliest:
                detail += "\nIt failed soon after a restart, and older changes aren't shown."
            evidence.append(Evidence("changes", "metric", "changes_before", len(before)))
        found.append(
            Finding(
                "sys.changes.before_failure",
                f"{scope}:{shown}",
                DOMAIN,
                severity,
                "possible",
                "Compares when it failed with when packages and settings changed.",
                title,
                detail,
                tuple(evidence),
                why,
                (),
                True,
                rank=_FIRST,
            )
        )
    return found


def _timeline(snapshot: dict, events: list[dict]) -> tuple[list[Finding], bool]:
    since = snapshot["since"]
    rows = [
        (e["row"]["at"], e["row"]["local"], e["kind"], e["title"], e["detail"], e["actions"])
        for e in events
        if e["row"]["end"] >= since
    ]
    counts = {(e["row"]["at"], e["kind"], e["title"]): e["count"] for e in events}
    boots = snapshot["boots"]["boots"]
    rows += [
        (boot["at"], boot["local"], "start", "this machine started", "", ())
        for boot in boots
        if boot["at"] >= since
    ]
    rows.sort(key=lambda r: (r[0], r[2], r[3]))
    shown = rows[-MAX_EVENTS:]
    found = []
    for at, local, kind, title, detail, actions in shown:
        evidence = [Evidence("changes", "metric", "at", at)]
        if (at, kind, title) in counts:
            evidence.append(Evidence("changes", "metric", "changes", counts[at, kind, title]))
            evidence.append(_excerpt("changed", detail))
        found.append(
            Finding(
                "sys.changes.timeline",
                f"{at:012d}:{kind}:{title}",
                DOMAIN,
                "info",
                "certain",
                "Read from package history, settings files' times and the system log.",
                f"{local}  {title}",
                detail,
                tuple(evidence),
                actions,
                (),
                True,
                rank=-at,
            )
        )
    return found, len(rows) > len(shown)


def _stops(snapshot: dict) -> list[Finding]:
    """Boots that ended with no shutdown: a crash, a flat battery or a held power button."""
    boots = snapshot["boots"]["boots"]
    found = []
    for boot in boots[:-1]:
        if boot.get("clean") is False and boot.get("end", 0) >= snapshot["since"]:
            identifier = str(boot.get("id", ""))
            actions = ()
            if _BOOT_ID.fullmatch(identifier):
                argv = ("journalctl", "-b", identifier, "-e", "-p", "warning")
                actions = (Action("read", "Read its last warnings", argv),)
            when = _clean(boot.get("end_local") or "an unknown time", 40)
            found.append(
                Finding(
                    "sys.changes.sudden_stop",
                    f"{boot['end']}",
                    DOMAIN,
                    "low",
                    "likely",
                    "The log of that start ends without a shutdown.",
                    f"This machine stopped without shutting down, around {when}",
                    "It may have crashed, lost power, or been turned off with the power button. "
                    "The log can't say which.",
                    (Evidence("changes", "metric", "last_line_at", boot["end"]),),
                    actions,
                )
            )
    return found


def _checks(snapshot: dict) -> list[Check]:
    packages, settings = snapshot["packages"], snapshot["settings"]
    checks = []
    recorded = [name for name in packages["recorded"] if name != "flatpak"]
    failures = [name for name in packages["failures"] if name != "transaction_limit"]
    if recorded and not failures:
        checks.append(Check("sys.changes.packages", "ran"))
    elif failures == ["no_package_history"]:
        checks.append(Check("sys.changes.packages", "unsupported", "no_package_history"))
    else:
        checks.append(Check("sys.changes.packages", "failed", (failures or ["unreadable"])[0]))
    if "transaction_limit" in packages["failures"]:
        checks.append(Check("sys.changes.packages_older", "skipped", "transaction_limit"))
    if recorded == ["rpm"]:
        checks.append(Check("sys.changes.removals", "unsupported", "only_install_times"))
    checks.append(Check("sys.changes.settings", "ran"))
    if settings.get("unreadable"):
        checks.append(Check("sys.changes.settings_rest", "skipped", "needs_root"))
    if settings.get("left_out") or not settings.get("complete", True):
        checks.append(Check("sys.changes.settings_older", "skipped", "output_truncated"))
    failure = str(snapshot["boots"].get("failure") or "")
    state = "skipped" if failure == "cannot_read_logs" else "failed" if failure else "ran"
    checks.append(Check("sys.changes.restarts", state, failure))
    ended = [b for b in snapshot["boots"]["boots"][:-1] if b.get("end", 0) >= snapshot["since"]]
    if any(type(boot.get("clean")) is not bool for boot in ended):
        reason = "empty" if all("clean" in boot for boot in ended) else "not_asked"
        checks.append(Check("sys.changes.stops", "skipped", reason))
    for scope in ("system", "user"):
        failure = str(snapshot["failed"][scope].get("failure") or "")
        if failure == "failed" and scope == "user":
            failure = "no_user_manager"
        missing = failure == "missing_program"
        state = "unsupported" if missing else "failed" if failure else "ran"
        checks.append(Check(f"sys.changes.{scope}_failures", state, failure))
    return checks


def report(snapshot: dict, version: str = "") -> Report:
    """Judge a snapshot. It reads nothing else, not even the clock."""
    checks = _checks(snapshot)
    complete = all(check.status == "ran" for check in checks)
    events = _events(snapshot)
    timeline, cut = _timeline(snapshot, events)
    if cut:
        checks.append(Check("sys.changes.older", "skipped", "event_limit"))
    findings = [*timeline, *_stops(snapshot), *_failures(snapshot, events, complete)]
    if not any(f.rule == "sys.changes.timeline" for f in findings):
        since = _clean(snapshot.get("since_local") or "the start of this period", 40)
        findings.append(
            Finding(
                "sys.changes.none",
                "none",
                DOMAIN,
                "info",
                "certain" if complete else "possible",
                "Read from package history, settings files' times and the system log.",
                f"No change is recorded since {since}",
                "Packages, settings files and restarts were looked at."
                if complete
                else "Not everything could be read, so there may have been one.",
            )
        )
    return Report(
        "system",
        "changes",
        "ok" if all(check.status == "ran" for check in checks) else "partial",
        snapshot["host"],
        (),
        tuple(checks),
        tuple(findings),
        (),
        version,
        str(snapshot.get("collected_at", "")),
        contract.EXIT_OK,
    )
