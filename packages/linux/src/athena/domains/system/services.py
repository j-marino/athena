"""Why services fail, which ones loop or need a reload, and what still runs old files.

collect() reads systemd, listening sockets, kernel versions and your own /proc entries into a
snapshot. report() is a pure function of that snapshot: identical snapshots give identical bytes.
"""

import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from athena import contract
from athena.contract import Action, Check, Evidence, Finding, Report
from athena.core import parsing
from athena.core.redact import redact_secrets
from athena.core.sanitize import agent_clean
from athena.domains.system import backends, journal
from athena.domains.system import host as system_host
from athena.domains.system.overview import collect as overview_collect
from athena.domains.system.overview import rules as overview_rules
from athena.safety import probe

SNAPSHOT_SCHEMA = "athena.snapshot/0"
DOMAIN = "system"
SECURITY_COMMAND = ("systemd-analyze", "security", "--json=short", "--no-pager")
FAILED_SYSTEM_COMMAND = ("systemctl", "--failed", "--output=json", "--no-pager")
FAILED_USER_COMMAND = ("systemctl", "--user", "--failed", "--output=json", "--no-pager")
LISTENING_COMMAND = ("ss", "-H", "-tulne")
# systemd-system.conf(5): the built-in start limit is 5 starts in 10 s (DefaultStartLimitBurst=,
# DefaultStartLimitIntervalSec=). NRestarts in systemd.service(5) counts every automatic restart
# since the counter was last reset, so this many is worth a look, but says nothing about now.
HISTORY_RESTARTS = 5
TOP_EXPOSED = 5  # As asked: the five most exposed. Athena never adds them into one score.
MAX_LISTED = 8
MAX_EXTRA_UNITS = 12  # Athena's own caps on extra reads, so a machine full of failures stays quick.
MAX_UNIT_LOGS = 12
MAX_LOG_LINES = 3
MAX_MAPS_LINES = 16_384  # Athena's own cap on how much of one /proc/PID/maps file is read.

REQUIRED_SOURCES = (
    "system_units",
    "user_units",
    "failed_system",
    "failed_user",
    "system_timers",
    "user_timers",
    "security",
    "listening",
    "kernel",
)
OPTIONAL_SOURCES = ("kernels", "dpkg_kernels")

_KNOWN_PREDICATES = frozenset({"OK", "MEDIUM", "EXPOSED", "UNSAFE"})
# Pseudo-files and scratch paths whose "(deleted)" mark is normal: memfd_create(2) code, shared
# memory and temporary files. Only a replaced program or library counts.
_IGNORED_DELETED_PREFIXES = ("/memfd:", "/dev/", "/SYSV", "/tmp/", "/var/tmp/", "/run/")
# Desktop session units. Restarting one would close your windows, so none is ever suggested.
_SESSION_UNIT_PREFIXES = (
    "app-",
    "at-spi-",
    "dbus",
    "gnome-session",
    "gnome-shell",
    "hyprland",
    "kwin",
    "mutter",
    "plasma-",
    "session-",
    "sway",
    "user@",
    "wayland",
    "xdg-desktop-portal",
)

# systemd.exec(5), "PROCESS EXIT CODES" (Table 10). A unit's process exits with one of these when
# systemd couldn't apply the unit's settings before running its program. Each is (kind, cause).
SETUP_FAILURES: dict[int, tuple[str, str]] = {
    200: ("bad_path", "couldn't enter its working folder (200/CHDIR; WorkingDirectory=)"),
    201: ("setup", "couldn't set its priority (201/NICE; Nice=)"),
    202: ("setup", "couldn't close inherited file descriptors (202/FDS)"),
    203: ("bad_path", "its program is missing or not executable (203/EXEC; ExecStart)"),
    204: ("oom", "ran out of memory before it could start (204/MEMORY)"),
    205: ("setup", "couldn't apply its resource limits (205/LIMITS; Limit*=)"),
    206: ("setup", "couldn't set its OOM score (206/OOM_ADJUST; OOMScoreAdjust=)"),
    207: ("setup", "couldn't set its signal mask (207/SIGNAL_MASK)"),
    208: ("setup", "couldn't set up its standard input (208/STDIN; StandardInput=)"),
    209: ("setup", "couldn't set up its standard output (209/STDOUT; StandardOutput=)"),
    210: ("bad_path", "couldn't change to its root folder (210/CHROOT; RootDirectory=)"),
    211: ("setup", "couldn't set its disk I/O priority (211/IOPRIO; IOScheduling*=)"),
    212: ("setup", "couldn't set its timer slack (212/TIMERSLACK; TimerSlackNSec=)"),
    213: ("permission", "couldn't set its secure bits (213/SECUREBITS; SecureBits=)"),
    214: ("setup", "couldn't set its CPU scheduler (214/SETSCHEDULER; CPUScheduling*=)"),
    215: ("setup", "couldn't set its CPU affinity (215/CPUAFFINITY; CPUAffinity=)"),
    216: ("permission", "its group doesn't exist or isn't allowed (216/GROUP; Group=)"),
    217: ("permission", "its user doesn't exist or isn't allowed (217/USER; User=)"),
    218: ("permission", "couldn't set its capabilities (218/CAPABILITIES; Capability*=)"),
    219: ("setup", "couldn't set up its control group (219/CGROUP)"),
    220: ("setup", "couldn't create its own session (220/SETSID)"),
    221: ("setup", "its start was stopped at a confirmation prompt (221/CONFIRM)"),
    222: ("setup", "couldn't set up its standard error (222/STDERR; StandardError=)"),
    224: ("permission", "its PAM session couldn't be set up (224/PAM; PAMName=)"),
    225: ("permission", "its network namespace couldn't be set up (225/NETWORK)"),
    226: ("permission", "its mount namespace couldn't be set up (226/NAMESPACE)"),
    227: ("permission", "couldn't set NoNewPrivileges= (227/NO_NEW_PRIVILEGES)"),
    228: ("permission", "its system call filter couldn't be applied (228/SECCOMP)"),
    229: ("permission", "its SELinux context couldn't be set (229/SELINUX_CONTEXT)"),
    230: ("setup", "its execution personality couldn't be set (230/PERSONALITY)"),
    231: ("permission", "its AppArmor profile couldn't be applied (231/APPARMOR_PROFILE)"),
    232: ("permission", "its address families couldn't be restricted (232/ADDRESS_FAMILIES)"),
    233: ("permission", "its runtime folder couldn't be set up (233/RUNTIME_DIRECTORY)"),
    235: ("permission", "its socket ownership couldn't be changed (235/CHOWN)"),
    236: ("permission", "its SMACK label couldn't be set (236/SMACK_PROCESS_LABEL)"),
    237: ("permission", "its kernel keyring couldn't be set up (237/KEYRING)"),
    238: ("permission", "its state folder couldn't be set up (238/STATE_DIRECTORY)"),
    239: ("permission", "its cache folder couldn't be set up (239/CACHE_DIRECTORY)"),
    240: ("permission", "its log folder couldn't be set up (240/LOGS_DIRECTORY)"),
    241: ("permission", "its config folder couldn't be set up (241/CONFIGURATION_DIRECTORY)"),
    242: ("setup", "its NUMA memory policy couldn't be set (242/NUMA_POLICY)"),
    243: ("permission", "its credentials couldn't be loaded (243/CREDENTIALS)"),
    245: ("permission", "its BPF filesystem restriction couldn't be applied (245/BPF)"),
}
# The shell's own codes for a command it couldn't run (126) or couldn't find (127). Other exit
# codes mean whatever the program says, so Athena doesn't guess at them.
SHELL_CAUSES: dict[int, tuple[str, str]] = {
    126: ("permission", "its command was found but can't be run (exit 126)"),
    127: ("bad_path", "its command wasn't found (exit 127)"),
}
# signal(7) numbers, with Linux's numbering (the same on x86-64).
_SIGNALS: dict[int, str] = {
    4: "SIGILL (illegal CPU instruction, which can mean a program built for a newer CPU)",
    6: "SIGABRT (aborted)",
    7: "SIGBUS (bus error)",
    8: "SIGFPE (arithmetic fault)",
    9: "SIGKILL (killed forcibly)",
    11: "SIGSEGV (segmentation fault)",
    13: "SIGPIPE (broken pipe)",
    15: "SIGTERM (terminated)",
}

# Journal lines that name a cause. systemd's own wording, so only what it prints matches.
_OOM_LOG = re.compile(
    r"out of memory|oom-kill|memory cgroup out of memory|cannot allocate memory|\benomem\b",
    re.IGNORECASE,
)
_PORT_IN_USE_LOG = re.compile(
    r"address already in use|\beaddrinuse\b|\bport \d+[^\n]{0,40}already in use"
    r"|failed to bind[^\n]{0,40}in use",
    re.IGNORECASE,
)
_DEPENDENCY_LOG = re.compile(
    r"dependency failed for\b|failed with result 'dependency'|bound to unit [^\n]+ which is "
    r"inactive|cannot add dependency job|unit [^\n]+ not found\.",
    re.IGNORECASE,
)
_START_LIMIT_LOG = re.compile(
    r"start request repeated too quickly|failed with result 'start-limit-hit'",
    re.IGNORECASE,
)
_PERMISSION_LOG = re.compile(
    r"permission denied|operation not permitted|insufficient privileges|\beacces\b|\beperm\b",
    re.IGNORECASE,
)
_MISSING_FILE_LOG = re.compile(r"no such file or directory|\benoent\b", re.IGNORECASE)
# systemd's routine lines. They repeat what the unit's fields say, and would push out the program's
# own words about what went wrong.
_CHATTER_LOG = re.compile(
    r"^(?:\S+: )?(?:Starting |Started |Stopping |Stopped |Deactivated successfully\."
    r"|Consumed .+ CPU time|Scheduled restart job|Main process exited|Failed with result)",
)
_SOCKET_LISTEN = re.compile(r"^(.+)\s+\((Stream|Datagram|SequentialPacket)\)$")
_RESULT = re.compile(r"[a-z][a-z-]{0,39}")


def _as_source(result: probe.ProbeResult) -> dict:
    return {
        "argv": list(result.argv),
        "exit_code": result.exit_code,
        "failure": result.failure,
        "stdout": result.stdout,
        "truncated": result.truncated,
    }


def _clean(text: object, limit: int = 200) -> str:
    return " ".join(agent_clean(str(text or ""), limit).split())


def _int(value: object) -> int:
    text = str(value or "").strip()
    return int(text) if text.lstrip("-").isdecimal() else 0


def _listed(items: list[str], limit: int = MAX_LISTED) -> str:
    shown = ", ".join(items[:limit])
    if len(items) > limit:
        return f"{shown}, and {len(items) - limit} more"
    return shown


def _scope_reason(reason: str, is_user: bool) -> str:
    """A user's manager that doesn't answer is a different thing from a broken system."""
    return "no_user_manager" if is_user and reason == "failed" else reason


def parse_units(text: str) -> dict[str, dict]:
    """Parse `systemctl show` stanzas into `{unit_id: properties}`.

    `Listen=` can appear more than once in a `.socket` stanza, so all of its lines are kept.
    """
    units: dict[str, dict] = {}
    for block in text.split("\n\n"):
        row: dict[str, object] = {}
        listens: list[str] = []
        for line in block.splitlines():
            key, sep, value = line.partition("=")
            if not sep:
                continue
            if key == "Listen":
                if value:
                    listens.append(value)
            else:
                row[key] = value
        unit_id = str(row.get("Id", "")).strip()
        if unit_id:
            if listens:
                row["Listen"] = listens
            units[unit_id] = row
    return units


def _failed_names(text: str) -> list[str]:
    rows = parsing.json_or(text, None)
    if not isinstance(rows, list):
        return []
    return [
        row["unit"].strip()
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("unit"), str) and row["unit"].strip()
    ]


def _enabled_timer_names(text: str, units: dict[str, dict]) -> list[str]:
    """Enabled timers from `list-unit-files` and loaded unit properties. Templates are skipped."""
    found: set[str] = set()
    rows = parsing.json_or(text, None)
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = str(row.get("unit_file", "")).strip()
            state = str(row.get("state", "")).strip()
            if name.endswith(".timer") and state in ("enabled", "enabled-runtime"):
                found.add(name)
    for name, info in units.items():
        if name.endswith(".timer") and info.get("UnitFileState") in ("enabled", "enabled-runtime"):
            found.add(name)
    return sorted(name for name in found if not name.endswith("@.timer"))


def _timer_target(timer_name: str, timer_info: dict) -> str:
    triggers = str(timer_info.get("Triggers", "")).split()
    for target in triggers:
        if target.endswith(".service"):
            return target
    if triggers:
        return triggers[0]
    # systemd.timer(5): Unit= defaults to the service with the same name as the timer.
    return timer_name.removesuffix(".timer") + ".service"


def _is_looping(info: dict) -> bool:
    """systemd is waiting to restart it right now (SubState=auto-restart) and hasn't failed it."""
    return info.get("SubState") == "auto-restart"


def _restarted_a_lot(info: dict) -> bool:
    """Running now, but restarted many times since its counter was last reset."""
    running = info.get("ActiveState") in ("active", "activating", "reloading")
    return running and _int(info.get("NRestarts", "0")) >= HISTORY_RESTARTS


def _service_failed(info: dict) -> bool:
    if info.get("ActiveState") == "failed":
        return True
    result = str(info.get("Result", "")).strip()
    return bool(result and result != "success")


def _deleted_real_path(raw: str) -> str:
    """The path before ' (deleted)' when it names a real file, not memfd, shared memory or /tmp."""
    trimmed = raw.rstrip("\r\n")
    if not trimmed.endswith(" (deleted)"):
        return ""
    path = trimmed.removesuffix(" (deleted)").strip()
    if not path.startswith("/") or path.startswith(_IGNORED_DELETED_PREFIXES):
        return ""
    return path


def read_processes(
    proc_root: Path = Path("/proc"),
    uid: int | None = None,
    own_pid: int | None = None,
) -> dict:
    """Read `/proc/PID/exe` and `/proc/PID/maps` for processes owned by `uid` (you, by default).

    Only executable mappings count, so regenerated caches and anonymous memory don't trigger false
    alarms. Other accounts' processes are counted but not read: their maps need root.
    """
    my_uid = os.getuid() if uid is None else uid
    skip_pid = os.getpid() if own_pid is None else own_pid
    empty = {
        "readable": False,
        "uid": my_uid,
        "checked": 0,
        "other_users": 0,
        "unreadable_own": 0,
        "stale": [],
    }
    try:
        entries = list(os.scandir(proc_root))
    except OSError:
        return empty
    checked = other_users = unreadable_own = 0
    stale: list[dict] = []
    for entry in entries:
        if not entry.name.isdecimal() or int(entry.name) == skip_pid:
            continue
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if st.st_uid != my_uid:
            other_users += 1
            continue
        pid_dir = proc_root / entry.name
        exe_denied = False
        try:
            raw_exe = os.readlink(pid_dir / "exe")
        except PermissionError:
            raw_exe, exe_denied = "", True
        except OSError:
            raw_exe = ""
        deleted_exe = _deleted_real_path(raw_exe)
        deleted_libs: set[str] = set()
        try:
            with open(pid_dir / "maps", encoding="utf-8", errors="replace") as maps_file:
                for index, line in enumerate(maps_file):
                    if index >= MAX_MAPS_LINES:
                        break
                    if " (deleted)" not in line:
                        continue
                    parts = line.split(None, 5)
                    # An executable mapping of a file (inode not 0) that was since deleted.
                    if len(parts) < 6 or "x" not in parts[1] or parts[4] == "0":
                        continue
                    path = _deleted_real_path(parts[5])
                    if path and path != deleted_exe:
                        deleted_libs.add(os.path.basename(path) or path)
        except PermissionError:
            if exe_denied or not deleted_exe:
                unreadable_own += 1
                continue
        except OSError:
            continue
        checked += 1
        if not deleted_exe and not deleted_libs:
            continue
        comm = _read_text(pid_dir / "comm").strip()
        unit, user_unit = "", False
        for cg_line in _read_text(pid_dir / "cgroup").splitlines():
            path = cg_line.partition("::")[2] or cg_line.split(":", 2)[-1]
            unit = parsing.systemd_unit(path)
            if unit:
                # Only a unit under your own user manager (user@UID.service) answers to --user.
                user_unit = "user@" in path
                break
        exe_name = os.path.basename(deleted_exe) if deleted_exe else ""
        fallback = exe_name or os.path.basename(raw_exe) or "process"
        stale.append(
            {
                "pid": int(entry.name),
                "comm": _clean(comm or fallback, 64) or "process",
                "unit": _clean(unit, 200),
                "user_unit": user_unit,
                "deleted_exe": _clean(exe_name, 120),
                "deleted_libs": sorted(
                    cleaned for lib in deleted_libs if (cleaned := _clean(lib, 120))
                ),
            }
        )
    stale.sort(key=lambda item: (item["comm"], item["pid"]))
    return {
        "readable": True,
        "uid": my_uid,
        "checked": checked,
        "other_users": other_users,
        "unreadable_own": unreadable_own,
        "stale": stale,
    }


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _needs_extra_units(units: dict[str, dict], failed: list[str], timers_stdout: str) -> list[str]:
    """Units the bulk read didn't return, that a failure or an enabled timer needs."""
    wanted: list[str] = []
    for name in failed:
        if name not in units and probe.valid_unit(name):
            wanted.append(name)
    for timer in _enabled_timer_names(timers_stdout, units):
        if timer not in units and probe.valid_unit(timer):
            wanted.append(timer)
        target = _timer_target(timer, units.get(timer, {}))
        if target not in units and probe.valid_unit(target):
            wanted.append(target)
    return list(dict.fromkeys(wanted))[:MAX_EXTRA_UNITS]


def _units_needing_logs(units: dict[str, dict], failed: list[str], timers_stdout: str) -> list[str]:
    """Units whose journal lines help explain a failure or a restart, persistent ones first."""
    candidates = list(failed)
    for name, info in sorted(units.items()):
        if info.get("ActiveState") == "failed" or _is_looping(info) or _restarted_a_lot(info):
            candidates.append(name)
    for timer in _enabled_timer_names(timers_stdout, units):
        target = _timer_target(timer, units.get(timer, {}))
        if target in units and _service_failed(units[target]):
            candidates.append(target)
    unique = [name for name in dict.fromkeys(candidates) if probe.valid_unit(name)]
    # Persistent units first, so a cap on reads drops transient leftovers, not real services.
    return sorted(
        unique,
        key=lambda name: (units.get(name, {}).get("UnitFileState") == "transient", name),
    )


def collect() -> dict:
    """Read systemd, listening sockets, kernel versions and your own /proc entries."""
    host = system_host.describe()
    is_apt = backends.name_for(host) == "apt"
    if is_apt:
        kernels_key, kernels_argv = (
            "dpkg_kernels",
            overview_collect.OPTIONAL_COMMANDS["dpkg_kernels"],
        )
    else:
        kernels_key, kernels_argv = "kernels", overview_collect.COMMANDS["kernels"]
    commands: dict[str, tuple[str, ...]] = {
        "system_units": probe.SYSTEM_UNITS_SHOW_ARGV,
        "user_units": probe.USER_UNITS_SHOW_ARGV,
        "failed_system": FAILED_SYSTEM_COMMAND,
        "failed_user": FAILED_USER_COMMAND,
        "system_timers": probe.SYSTEM_ENABLED_TIMERS_ARGV,
        "user_timers": probe.USER_ENABLED_TIMERS_ARGV,
        "security": SECURITY_COMMAND,
        "listening": LISTENING_COMMAND,
        "kernel": overview_collect.COMMANDS["kernel"],
        kernels_key: kernels_argv,
    }
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {name: pool.submit(probe.run, argv) for name, argv in commands.items()}
        log_reader = pool.submit(journal.is_log_reader)
        processes = pool.submit(read_processes)
    sources = {name: _as_source(future.result()) for name, future in futures.items()}

    extra_units: dict[str, dict[str, dict]] = {"system": {}, "user": {}}
    unit_logs: dict[str, dict[str, dict]] = {"system": {}, "user": {}}
    logs_omitted = {"system": 0, "user": 0}
    for scope in ("system", "user"):
        is_user = scope == "user"
        units_src = sources[f"{scope}_units"]
        if units_src["failure"] == "missing_program":
            continue
        units = parse_units(units_src["stdout"]) if not units_src["failure"] else {}
        failed = _failed_names(sources[f"failed_{scope}"]["stdout"])
        timers = sources[f"{scope}_timers"]["stdout"]
        for name in _needs_extra_units(units, failed, timers):
            read = probe.read_unit_properties(name, user=is_user)
            extra_units[scope][name] = _as_source(read)
            if read.ok:
                units.update(parse_units(read.stdout))
        wanted = _units_needing_logs(units, failed, timers)
        logs_omitted[scope] = max(0, len(wanted) - MAX_UNIT_LOGS)
        for name in wanted[:MAX_UNIT_LOGS]:
            unit_logs[scope][name] = _as_source(probe.read_unit_journal(name, user=is_user))
    return {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "services",
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": host,
        "log_reader": log_reader.result(),
        "sources": sources,
        "extra_units": extra_units,
        "unit_logs": unit_logs,
        "unit_logs_omitted": logs_omitted,
        "processes": processes.result(),
    }


class BadSnapshot(ValueError):
    """A saved snapshot can't be used."""


def check_snapshot(data: object) -> dict:
    """A snapshot from a file could hold anything, so its shape is checked before it's used."""
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot("This isn't an Athena services snapshot.")
    if data.get("kind") != "services" or not isinstance(data.get("host"), dict):
        raise BadSnapshot("This snapshot isn't of services.")
    sources = data.get("sources")
    if not isinstance(sources, dict):
        raise BadSnapshot("This snapshot is missing its command outputs.")
    for name in REQUIRED_SOURCES:
        source = sources.get(name)
        if not isinstance(source, dict) or not isinstance(source.get("stdout"), str):
            raise BadSnapshot(f"This snapshot is missing its {name} data.")
    for name in OPTIONAL_SOURCES:
        source = sources.get(name)
        if source is not None and (
            not isinstance(source, dict) or not isinstance(source.get("stdout"), str)
        ):
            raise BadSnapshot(f"This snapshot has unreadable {name} data.")
    processes = data.get("processes")
    if not isinstance(processes, dict) or not isinstance(processes.get("stale"), list):
        raise BadSnapshot("This snapshot is missing its process data.")
    for field_name in ("extra_units", "unit_logs"):
        mapping = data.get(field_name)
        if mapping is not None and (
            not isinstance(mapping, dict) or not all(isinstance(v, dict) for v in mapping.values())
        ):
            raise BadSnapshot(f"This snapshot has unreadable {field_name} data.")
    return data


def _relevant_log_lines(source: dict | None) -> tuple[list[str], list[str]]:
    """All cleaned messages, for matching causes, and the last few distinct ones to show."""
    if not isinstance(source, dict) or not isinstance(source.get("stdout"), str):
        return [], []
    rows = journal.entries(source["stdout"], bool(source.get("truncated")))
    all_lines: list[str] = []
    informative: list[str] = []
    for row in rows:
        raw = journal.field_text(row.get("MESSAGE"))
        if not raw:
            continue
        cleaned = _clean(redact_secrets(raw[:2000]), 220)
        if len(cleaned) < 3:
            continue
        all_lines.append(cleaned)
        if not _CHATTER_LOG.search(cleaned) and (not informative or informative[-1] != cleaned):
            informative.append(cleaned)
    chosen = informative[-MAX_LOG_LINES:]
    if not chosen and all_lines:
        chosen = list(dict.fromkeys(all_lines[-MAX_LOG_LINES:]))
    return all_lines, chosen


def _cause(result: str, code: int, status: int, load: str, joined: str) -> tuple[str, str] | None:
    """The first cause that fits, most certain first: systemd's own fields, then the log."""
    if result == "oom-kill":
        return ("oom", "the kernel's out-of-memory killer stopped it")
    if code == 1 and status in SETUP_FAILURES:
        return SETUP_FAILURES[status]
    if result in ("timeout", "watchdog"):
        if result == "timeout":
            return ("timeout", "it timed out while starting or stopping (TimeoutStartSec=)")
        return ("timeout", "it stopped answering its watchdog (WatchdogSec=)")
    if load == "not-found":
        return ("missing_dependency", "its unit file wasn't found")
    if load in ("bad-setting", "error"):
        return ("config", f"its unit file has an invalid setting (LoadState={load})")
    if code == 1 and status in SHELL_CAUSES:
        return SHELL_CAUSES[status]
    if _OOM_LOG.search(joined):
        return ("oom", "its log reports that memory ran out")
    if _PORT_IN_USE_LOG.search(joined):
        return ("port_in_use", "a port or address it needs is already in use by another program")
    if _DEPENDENCY_LOG.search(joined):
        return ("missing_dependency", "a unit it needs failed or wasn't found")
    if _PERMISSION_LOG.search(joined):
        return ("permission", "its log reports permission denied")
    if _MISSING_FILE_LOG.search(joined):
        return ("bad_path", "its log reports a file or folder it needs is missing")
    if result == "resources":
        return ("resources", "systemd didn't have the resources to start it")
    if code in (2, 3) or result in ("signal", "core-dump"):
        what = _SIGNALS.get(status, f"signal {status}" if status else "an uncaught signal")
        dumped = " and dumped core" if code == 3 or result == "core-dump" else ""
        return ("signal", f"it crashed: {what}{dumped}")
    if code == 1 and status:
        return ("exit_code", f"it exited with status {status}")
    if result and result != "success":
        return ("failed", f"it failed with Result={result}")
    return None


def explain_failure(info: dict, log_lines: list[str]) -> tuple[str, str]:
    """A plain cause, as `(kind, text)`, from systemd's fields and, if needed, the unit's log."""
    raw = str(info.get("Result", "")).strip()
    result = raw if _RESULT.fullmatch(raw) else ""
    code = _int(info.get("ExecMainCode", "0"))
    status = _int(info.get("ExecMainStatus", "0"))
    load = str(info.get("LoadState", "")).strip()
    joined = "\n".join(log_lines)
    cause = _cause(result, code, status, load, joined)
    if result == "start-limit-hit" or _START_LIMIT_LOG.search(joined):
        if cause:
            return "start_limit_hit", f"start limit hit after repeated failures: {cause[1]}"
        return "start_limit_hit", "start limit hit: it restarted too often in a short time"
    return cause or ("unknown", "systemd recorded a failure, with no exit status or log reason")


def _status_summary(info: dict) -> str:
    parts: list[str] = []
    raw = str(info.get("Result", "")).strip()
    if raw and raw != "success" and _RESULT.fullmatch(raw):
        parts.append(f"Result={raw}")
    code = _int(info.get("ExecMainCode", "0"))
    status = _int(info.get("ExecMainStatus", "0"))
    code_word = {1: "exited", 2: "killed", 3: "dumped"}.get(code, "")
    if code_word and (status or raw not in ("", "success")):
        parts.append(f"code={code_word}, status={status}")
    restarts = _int(info.get("NRestarts", "0"))
    if restarts > 0:
        parts.append(f"restarts={restarts}")
    return ", ".join(parts) or "no exit status recorded"


def _merged_units(snapshot: dict, scope: str) -> dict[str, dict]:
    units = parse_units(snapshot["sources"][f"{scope}_units"]["stdout"])
    extra = (snapshot.get("extra_units") or {}).get(scope) or {}
    for source in extra.values():
        if isinstance(source, dict) and not source.get("failure"):
            units.update(parse_units(str(source.get("stdout", ""))))
    return units


def _unit_actions(
    unit: str, *, user: bool, transient: bool, looping: bool = False
) -> tuple[Action, ...]:
    """Copy-only suggestions, each with its undo where there is one."""
    if not probe.valid_unit(unit):
        return ()
    scope = ("--user",) if user else ()
    read = Action(
        "status", "Read its status and logs", ("systemctl", *scope, "status", "--no-pager", unit)
    )
    if looping:
        if user:
            stop = Action(
                "stop",
                "Stop the restart loop while you fix it",
                ("systemctl", "--user", "stop", unit),
                "user_change",
                undo=("systemctl", "--user", "start", unit),
            )
        else:
            stop = Action(
                "stop",
                "Stop the restart loop while you fix it",
                ("sudo", "systemctl", "stop", unit),
                "system_change",
                needs_root=True,
                undo=("sudo", "systemctl", "start", unit),
            )
        return (read, stop)
    if transient:
        clear = (
            Action(
                "reset",
                "Clear this leftover transient failure",
                ("systemctl", "--user", "reset-failed", unit),
                "user_change",
            )
            if user
            else Action(
                "reset",
                "Clear this leftover transient failure",
                ("sudo", "systemctl", "reset-failed", unit),
                "system_change",
                needs_root=True,
            )
        )
        return (read, clear)
    restart = (
        Action(
            "restart",
            "Try starting it again",
            ("systemctl", "--user", "restart", unit),
            "user_change",
        )
        if user
        else Action(
            "restart",
            "Try starting it again",
            ("sudo", "systemctl", "restart", unit),
            "system_change",
            needs_root=True,
        )
    )
    return (read, restart)


def _unit_evidence(
    source_id: str,
    clean_unit: str,
    info: dict,
    cause_key: str,
    shown_logs: list[str],
) -> tuple[Evidence, ...]:
    items: list[Evidence] = [
        Evidence(source_id, "excerpt", "unit", text=clean_unit, trust="external"),
        Evidence(source_id, "metric", "cause", cause_key),
        Evidence(source_id, "metric", "exec_main_code", _int(info.get("ExecMainCode", "0"))),
        Evidence(source_id, "metric", "exec_main_status", _int(info.get("ExecMainStatus", "0"))),
        Evidence(source_id, "metric", "restarts", _int(info.get("NRestarts", "0"))),
    ]
    raw = str(info.get("Result", "")).strip()
    if raw:
        items.append(
            Evidence(source_id, "excerpt", "result", text=_clean(raw, 80), trust="external")
        )
    for line in shown_logs:
        items.append(Evidence("unit_logs", "excerpt", "log", text=line, trust="external"))
    return tuple(items)


def _judge_scope_units(snapshot: dict, scope: str) -> tuple[list[Finding], list[Check], bool, bool]:
    """Failed units, restart loops and NeedDaemonReload for one scope.

    Returns `(findings, checks, system_logs_unread, logs_capped)`.
    """
    is_user = scope == "user"
    units_src = snapshot["sources"][f"{scope}_units"]
    failed_src = snapshot["sources"][f"failed_{scope}"]
    check_id = f"sys.services.{scope}_units"
    if "missing_program" in (units_src.get("failure"), failed_src.get("failure")):
        return [], [Check(check_id, "unsupported", "missing_program")], False, False

    units = _merged_units(snapshot, scope)
    if units_src.get("failure") or not units:
        reason = units_src.get("failure") or "unreadable"
        return [], [Check(check_id, "failed", _scope_reason(reason, is_user))], False, False
    # Without the failed list, the units are still judged, but the check says it was incomplete.
    if failed_src.get("failure"):
        checks = [Check(check_id, "failed", _scope_reason(failed_src["failure"], is_user))]
    else:
        checks = [Check(check_id, "ran")]
    findings: list[Finding] = []
    logs_map = (snapshot.get("unit_logs") or {}).get(scope) or {}
    log_reader = bool(snapshot.get("log_reader"))
    logs_unread = False
    source_id = f"{scope}_units"
    scope_word = "Your unit" if is_user else "System unit"

    failed_names = set(_failed_names(failed_src["stdout"]))
    failed_names.update(name for name, info in units.items() if info.get("ActiveState") == "failed")
    for unit in sorted(failed_names):
        info = units.get(unit, {"Id": unit, "ActiveState": "failed"})
        clean_unit = _clean(unit, 200) or "unknown.service"
        all_logs, shown_logs = _relevant_log_lines(logs_map.get(unit))
        cause_key, cause_text = explain_failure(info, all_logs)
        transient = info.get("UnitFileState") == "transient"
        detail = [
            f"Saw: {_status_summary(info)}"
            + (" (a one-off transient unit)." if transient else "."),
            f"Means: {cause_text}.",
        ]
        detail.extend(f"  - {line}" for line in shown_logs)
        if not shown_logs and not is_user and not log_reader:
            logs_unread = True
            detail.append(
                "Your account can't read the system journal (not in wheel, adm or "
                "systemd-journal), so no log lines were checked."
            )
        severity = "low" if is_user or transient else "medium"
        findings.append(
            Finding(
                "sys.services.failed",
                f"failed:{scope}:{clean_unit}",
                DOMAIN,
                severity,
                "certain",
                "Read from systemd unit properties and the unit's journal for this boot.",
                f"{scope_word} {clean_unit} failed: {cause_text.split(' (')[0]}",
                "\n".join(detail),
                _unit_evidence(source_id, clean_unit, info, cause_key, shown_logs),
                _unit_actions(unit, user=is_user, transient=transient),
                (),
                True,
            )
        )

    for unit, info in sorted(units.items()):
        if unit in failed_names:
            continue
        loops = _is_looping(info)
        if not loops and not _restarted_a_lot(info):
            continue
        clean_unit = _clean(unit, 200) or "unknown.service"
        restarts = _int(info.get("NRestarts", "0"))
        all_logs, shown_logs = _relevant_log_lines(logs_map.get(unit))
        cause_key, cause_text = explain_failure(info, all_logs)
        if loops:
            detail = [
                f"Saw: waiting between automatic restarts (SubState=auto-restart); "
                f"{_status_summary(info)}.",
                f"Means: systemd keeps restarting it, and it isn't marked failed, so it can loop "
                f"without end. Last run: {cause_text}.",
            ]
            kind, title = (
                "sys.services.restart_loop",
                f"{scope_word} {clean_unit} is restarting in a loop",
            )
            severity, key = ("medium" if is_user else "high"), f"loop:{scope}:{clean_unit}"
        else:
            detail = [
                f"Saw: running now, with NRestarts={restarts} (counted since the counter was "
                "last reset).",
                "Means: it has restarted itself that many times. That may all be old. If it "
                "keeps happening, the log lines below show why.",
            ]
            kind, title = (
                "sys.services.restart_loop",
                f"{scope_word} {clean_unit} has restarted {restarts} times",
            )
            severity, key = "low", f"restarts:{scope}:{clean_unit}"
        detail.extend(f"  - {line}" for line in shown_logs)
        if not shown_logs and not is_user and not log_reader:
            logs_unread = True
        findings.append(
            Finding(
                kind,
                key,
                DOMAIN,
                severity,
                "certain",
                "Read from systemd's SubState and NRestarts counter.",
                title,
                "\n".join(detail),
                _unit_evidence(source_id, clean_unit, info, cause_key, shown_logs),
                _unit_actions(unit, user=is_user, transient=False, looping=loops),
                (),
                True,
            )
        )

    changed = sorted(
        _clean(unit, 200)
        for unit, info in units.items()
        if info.get("NeedDaemonReload") == "yes" and _clean(unit, 200)
    )
    if changed:
        listed = _listed(changed)
        if is_user:
            action = Action(
                "reload",
                "Reload your changed user unit files",
                ("systemctl", "--user", "daemon-reload"),
                "user_change",
            )
            noun = "user unit"
        else:
            action = Action(
                "reload",
                "Reload changed system unit files",
                ("sudo", "systemctl", "daemon-reload"),
                "system_change",
                needs_root=True,
            )
            noun = "system unit"
        plural = "" if len(changed) == 1 else "s"
        findings.append(
            Finding(
                "sys.services.daemon_reload",
                f"daemon-reload:{scope}",
                DOMAIN,
                "low",
                "certain",
                "systemd reports NeedDaemonReload=yes on these loaded units.",
                f"{len(changed)} {noun}{plural} changed on disk and need daemon-reload",
                f"Saw: {listed}.\n"
                "Means: systemd is still using the older unit file in memory. daemon-reload "
                "re-reads unit files without restarting running services.",
                (
                    Evidence(source_id, "excerpt", "units", text=listed, trust="external"),
                    Evidence(source_id, "metric", "count", len(changed)),
                ),
                (action,),
                (),
                True,
            )
        )

    omitted = _int((snapshot.get("unit_logs_omitted") or {}).get(scope, 0))
    return findings, checks, logs_unread, omitted > 0


def _timer_never_ran(info: dict) -> bool:
    empty = {"", "0", "n/a", "infinity"}
    return (
        str(info.get("LastTriggerUSec", "")).strip() in empty
        and str(info.get("LastTriggerUSecMonotonic", "")).strip() in empty
    )


def _judge_scope_timers(snapshot: dict, scope: str) -> tuple[list[Finding], list[Check]]:
    is_user = scope == "user"
    timers_src = snapshot["sources"][f"{scope}_timers"]
    units_src = snapshot["sources"][f"{scope}_units"]
    check_id = f"sys.services.{scope}_timers"
    if "missing_program" in (timers_src.get("failure"), units_src.get("failure")):
        return [], [Check(check_id, "unsupported", "missing_program")]
    rows = None if timers_src.get("failure") else parsing.json_or(timers_src["stdout"], None)
    if not isinstance(rows, list) or units_src.get("failure"):
        reason = timers_src.get("failure") or units_src.get("failure") or "unreadable"
        return [], [Check(check_id, "failed", _scope_reason(reason, is_user))]

    units = _merged_units(snapshot, scope)
    logs_map = (snapshot.get("unit_logs") or {}).get(scope) or {}
    checks = [Check(check_id, "ran")]
    findings: list[Finding] = []
    label = "Your enabled timer" if is_user else "Enabled system timer"
    for timer in _enabled_timer_names(timers_src["stdout"], units):
        t_info = units.get(timer, {})
        target = _timer_target(timer, t_info)
        s_info = units.get(target, {})
        clean_timer = _clean(timer, 200) or "unknown.timer"
        clean_target = _clean(target, 200) or "unknown.service"
        scope_flag = ("--user",) if is_user else ()
        if s_info and _service_failed(s_info):
            all_logs, shown_logs = _relevant_log_lines(logs_map.get(target))
            cause_key, cause_text = explain_failure(s_info, all_logs)
            detail = [
                f"Saw: {clean_timer} triggers {clean_target} ({_status_summary(s_info)}).",
                f"Means: its last scheduled run failed: {cause_text}.",
            ]
            detail.extend(f"  - {line}" for line in shown_logs)
            actions = (
                (
                    Action(
                        "status",
                        "Check the triggered service",
                        ("systemctl", *scope_flag, "status", "--no-pager", target),
                    ),
                )
                if probe.valid_unit(target)
                else ()
            )
            findings.append(
                Finding(
                    "sys.services.timer_service_failed",
                    f"timer-failed:{scope}:{clean_timer}",
                    DOMAIN,
                    "low" if is_user else "medium",
                    "certain",
                    "Read from the enabled timer's Triggers= unit and its last Result.",
                    f"{label} {clean_timer} last failed in {clean_target}",
                    "\n".join(detail),
                    _unit_evidence(f"{scope}_timers", clean_timer, s_info, cause_key, shown_logs),
                    actions,
                    (),
                    True,
                )
            )
        elif _timer_never_ran(t_info):
            findings.append(
                _never_ran_finding(scope, label, timer, clean_timer, clean_target, t_info)
            )
    return findings, checks


def _never_ran_finding(
    scope: str, label: str, timer: str, clean_timer: str, clean_target: str, info: dict
) -> Finding:
    is_user = scope == "user"
    active = info.get("ActiveState") == "active"
    scope_flag = ("--user",) if is_user else ()
    raw_next = _clean(info.get("NextElapseUSecRealtime", ""), 80)
    has_next = raw_next not in ("", "0", "n/a", "infinity")
    if not active:
        detail = (
            f"Saw: {clean_timer} (for {clean_target}) is enabled but not active, with no "
            "recorded trigger.\n"
            "Means: it won't fire until it's started, or until the next boot. That happens when "
            "it's enabled without starting it."
        )
        if probe.valid_unit(timer):
            start_argv = (
                ("systemctl", "--user", "start", timer)
                if is_user
                else ("sudo", "systemctl", "start", timer)
            )
            stop_argv = (
                ("systemctl", "--user", "stop", timer)
                if is_user
                else ("sudo", "systemctl", "stop", timer)
            )
            actions = (
                Action(
                    "start",
                    "Start the timer now",
                    start_argv,
                    "user_change" if is_user else "system_change",
                    needs_root=not is_user,
                    undo=stop_argv,
                ),
            )
        else:
            actions = ()
    else:
        next_note = f" Next scheduled run: {raw_next}." if has_next else ""
        detail = (
            f"Saw: {clean_timer} (for {clean_target}) is active, with no recorded trigger yet."
            f"{next_note}\n"
            "Means: it hasn't fired yet. That's normal soon after enabling it, but worth checking "
            "if it should have run by now."
        )
        actions = (
            (
                Action(
                    "status",
                    "See when it is due next",
                    ("systemctl", *scope_flag, "status", "--no-pager", timer),
                ),
            )
            if probe.valid_unit(timer)
            else ()
        )
    evidence = [
        Evidence(f"{scope}_timers", "excerpt", "timer", text=clean_timer, trust="external"),
        Evidence(f"{scope}_timers", "excerpt", "service", text=clean_target, trust="external"),
        Evidence(f"{scope}_timers", "metric", "active", int(active)),
    ]
    if has_next and active:
        evidence.append(
            Evidence(f"{scope}_timers", "excerpt", "next_elapse", text=raw_next, trust="external")
        )
    return Finding(
        "sys.services.timer_never_ran",
        f"timer-never:{scope}:{clean_timer}",
        DOMAIN,
        "low",
        "certain",
        "Read from systemd's UnitFileState and LastTriggerUSec.",
        f"{label} {clean_timer} has never run" + ("" if active else " (not started)"),
        detail,
        tuple(evidence),
        actions,
        (),
        True,
    )


def _restartable_user_service(unit: str) -> bool:
    if not unit.endswith(".service") or not probe.valid_unit(unit):
        return False
    return not unit.startswith(_SESSION_UNIT_PREFIXES)


def _judge_processes(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    proc = snapshot["processes"]
    if not proc.get("readable"):
        return [], [
            Check("sys.services.own_processes", "failed", "unreadable"),
            Check("sys.services.other_processes", "failed", "unreadable"),
        ]
    other_users = _int(proc.get("other_users", 0))
    unreadable_own = _int(proc.get("unreadable_own", 0))
    checks = [Check("sys.services.own_processes", "ran")]
    if other_users:
        checks.append(Check("sys.services.other_processes", "skipped", "other_users"))
    elif unreadable_own:
        checks.append(Check("sys.services.other_processes", "skipped", "unreadable"))
    else:
        checks.append(Check("sys.services.other_processes", "ran"))

    stale = [row for row in proc.get("stale", []) if isinstance(row, dict)]
    if not stale:
        return [], checks

    programs: list[str] = []
    deleted_files: set[str] = set()
    restartable: list[str] = []
    has_deleted_exe = False
    for item in stale:
        comm = _clean(item.get("comm", "process"), 64) or "process"
        unit = _clean(item.get("unit", ""), 200)
        # One app can be dozens of processes, so its unit is named once.
        label = unit or f"{comm} (PID {_int(item.get('pid'))})"
        if label not in programs:
            programs.append(label)
        exe = _clean(item.get("deleted_exe", ""), 120)
        if exe:
            has_deleted_exe = True
            deleted_files.add(exe if len(exe) >= 3 else f"binary {exe}")
        for lib in item.get("deleted_libs") or []:
            cleaned = _clean(lib, 120)
            if cleaned:
                deleted_files.add(cleaned if len(cleaned) >= 3 else f"lib {cleaned}")
        if item.get("user_unit") and _restartable_user_service(unit) and unit not in restartable:
            restartable.append(unit)

    scope_note = (
        f"Not checked: {other_users} programs of other accounts, as reading them needs root"
        + (
            f", and {unreadable_own} of your own that don't let Athena read them"
            if unreadable_own
            else ""
        )
        + "."
        if other_users or unreadable_own
        else "Checked every program you run."
    )
    actions: tuple[Action, ...] = ()
    if 0 < len(restartable) <= 4:
        actions = (
            Action(
                "restart",
                "Restart your affected background user services",
                ("systemctl", "--user", "restart", *restartable),
                "user_change",
            ),
        )
    programs_text = _listed(programs)
    files_text = _listed(sorted(deleted_files)) or "deleted shared files"
    count = len(stale)
    kind = "binaries or libraries" if has_deleted_exe else "libraries"
    return [
        Finding(
            "sys.services.deleted_files",
            "processes:deleted_files",
            DOMAIN,
            "low",
            "certain",
            "Read from your own processes' /proc/PID/exe links and executable /proc/PID/maps rows.",
            f"{count} of your running {'program' if count == 1 else 'programs'} still "
            f"{'runs' if count == 1 else 'run'} old, deleted {kind}",
            f"Saw: {programs_text}.\n"
            f"Replaced files still mapped in memory: {files_text}.\n"
            "Means: an update replaced these files on disk, so the running copies don't use the "
            "new code until they restart. " + scope_note,
            (
                Evidence(
                    "processes", "excerpt", "programs", text=_listed(programs), trust="external"
                ),
                Evidence("processes", "metric", "count", count),
                Evidence("processes", "metric", "checked", _int(proc.get("checked", 0))),
            ),
            actions,
            (),
            True,
        )
    ], checks


def parse_security(text: str) -> list[tuple[str, float, str]] | None:
    """`(unit, exposure, predicate)` for each service in `systemd-analyze security --json=short`.

    Each exposure is that unit's own figure, from 0.0 (tightest) to 10.0 (least restricted).
    """
    rows = parsing.json_or(text, None)
    if not isinstance(rows, list):
        return None
    found: list[tuple[str, float, str]] = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("unit"), str):
            continue
        unit = row["unit"].strip()
        if not unit.endswith(".service"):
            continue
        try:
            exposure = round(float(row.get("exposure")), 1)
        except (TypeError, ValueError):
            continue
        if not 0.0 <= exposure <= 10.0:
            continue
        pred = str(row.get("predicate", "")).strip().upper()
        found.append((unit, exposure, pred if pred in _KNOWN_PREDICATES else ""))
    return found


def _loopback(host: str, dev: str) -> bool:
    return host == "::1" or host.startswith("127.") or dev == "lo"


def _network_facing_services(listening: str, system_units: dict[str, dict]) -> dict[str, set[str]]:
    """Each `.service` with a non-loopback listener, as its `PROTO PORT` labels.

    Socket-activated services get their ports from their `.socket` units, since systemd owns those
    sockets. Others are matched by the cgroup `ss -e` shows for each listening socket.
    """
    facing: dict[str, set[str]] = {}
    for name, info in system_units.items():
        if not name.endswith(".socket") or info.get("ActiveState") != "active":
            continue
        triggers = [t for t in str(info.get("Triggers", "")).split() if t.endswith(".service")]
        target = triggers[0] if triggers else name.removesuffix(".socket") + ".service"
        for raw in info.get("Listen") or []:
            match = _SOCKET_LISTEN.match(str(raw).strip())
            if not match or match[1].strip().startswith(("/", "@")):
                continue
            parsed = parsing.ss_address(match[1].strip())
            if parsed is None or _loopback(parsed[0], parsed[1]) or not parsed[2].isdecimal():
                continue
            proto = "UDP" if match[2] == "Datagram" else "TCP"
            facing.setdefault(target, set()).add(f"{proto} {parsed[2]}")
    for sock in parsing.ss_sockets(listening):
        host, dev, port = sock["local"]
        unit = sock["unit"]
        if _loopback(host, dev) or not unit.endswith(".service"):
            continue
        facing.setdefault(unit, set()).add(f"{sock['proto'].upper()} {port}")
    return facing


def _port_sort_key(label: str) -> tuple[int, str]:
    proto, _, port = label.partition(" ")
    return (int(port) if port.isdecimal() else 70_000, proto)


def _judge_exposure(
    snapshot: dict, system_units: dict[str, dict]
) -> tuple[list[Finding], list[Check]]:
    sec_src = snapshot["sources"]["security"]
    lis_src = snapshot["sources"]["listening"]
    if "missing_program" in (sec_src.get("failure"), lis_src.get("failure")):
        return [], [Check("sys.services.exposure", "unsupported", "missing_program")]
    if sec_src.get("failure") or lis_src.get("failure"):
        reason = sec_src.get("failure") or lis_src.get("failure") or "failed"
        return [], [Check("sys.services.exposure", "failed", reason)]
    entries = parse_security(sec_src["stdout"])
    if entries is None:
        return [], [Check("sys.services.exposure", "failed", "unreadable")]

    checks = [Check("sys.services.exposure", "ran")]
    facing = _network_facing_services(lis_src["stdout"], system_units)
    matched = [
        (unit, score, pred, sorted(facing[unit], key=_port_sort_key))
        for unit, score, pred in entries
        if unit in facing
    ]
    if not matched:
        return [
            Finding(
                "sys.services.network_exposure",
                "exposure:network",
                DOMAIN,
                "info",
                "certain",
                "Cross-checked systemd-analyze security against non-loopback ss -tulne listeners.",
                "No network-facing system service is listening right now",
                "None of the system services that systemd-analyze checked listens beyond this "
                "machine. For open ports of other programs and the firewall, run: "
                "athena overview ports",
            )
        ], checks

    matched.sort(key=lambda item: (-item[1], item[0]))
    top = matched[:TOP_EXPOSED]
    lines: list[str] = []
    evidence: list[Evidence] = []
    for unit, score, pred, ports in top:
        clean_unit = _clean(unit, 200) or "unknown.service"
        ports_text = ", ".join(_clean(p, 20) for p in ports[:4])
        if len(ports) > 4:
            ports_text += f", +{len(ports) - 4} more"
        line = f"{clean_unit}: {score:.1f}{f' {pred}' if pred else ''} ({ports_text})"
        lines.append(line)
        evidence.append(Evidence("security", "excerpt", "service", text=line, trust="external"))
        evidence.append(Evidence("security", "metric", "exposure", score))

    top_unit = top[0][0]
    actions: tuple[Action, ...] = ()
    if probe.valid_unit(top_unit):
        actions = (
            Action(
                "inspect",
                "See which systemd unit settings the first service leaves open",
                ("systemd-analyze", "security", "--no-pager", top_unit),
            ),
        )
    shown = (
        f"Top {len(top)} of {len(matched)} network-facing services"
        if len(matched) > len(top)
        else f"{len(top)} network-facing service{'' if len(top) == 1 else 's'}"
    )
    return [
        Finding(
            "sys.services.network_exposure",
            "exposure:network",
            DOMAIN,
            "info",
            "certain",
            "Each unit's own systemd-analyze security exposure, for the system services that "
            "listen beyond loopback (ss -tulne).",
            f"systemd sandboxing of {shown.lower()} (information only)",
            "\n".join(f"  - {line}" for line in lines) + "\n"
            "Each number is one unit's own figure (0 tightest to 10 least restricted). It isn't "
            "a score for your system, and it only counts systemd's unit settings, not what the "
            "program does itself or your firewall (see: athena overview ports).",
            tuple(evidence),
            actions,
            (),
            True,
        )
    ], checks


def report(snapshot: dict, version: str = "") -> Report:
    """Judge a services snapshot. Pure: reads nothing outside `snapshot`."""
    checks: list[Check] = []
    findings: list[Finding] = []

    unit_problems: list[Finding] = []
    logs_unread = logs_capped = False
    for scope in ("system", "user"):
        unit_findings, unit_checks, unread, capped = _judge_scope_units(snapshot, scope)
        timer_findings, timer_checks = _judge_scope_timers(snapshot, scope)
        unit_problems += unit_findings + timer_findings
        checks += unit_checks + timer_checks
        logs_unread = logs_unread or (scope == "system" and unread)
        logs_capped = logs_capped or capped
    findings += unit_problems
    all_unit_checks_ran = all(check.status == "ran" for check in checks)

    if logs_unread:
        checks.append(Check("sys.services.system_logs", "skipped", "cannot_read_logs"))
    if logs_capped:
        checks.append(Check("sys.services.unit_logs", "skipped", "too_many_units"))

    if all_unit_checks_ran and not unit_problems:
        findings.append(
            Finding(
                "sys.services.healthy",
                "units",
                DOMAIN,
                "info",
                "certain",
                "Read from systemd for system and user units, and enabled timers.",
                "No failed, looping or un-reloaded units, and no broken enabled timers",
                "Checked system and user units and enabled timers. For boot-wide warnings across "
                "all programs, run: athena system journal",
            )
        )

    proc_findings, proc_checks = _judge_processes(snapshot)
    findings += proc_findings
    checks += proc_checks

    kern_findings, kern_checks = overview_rules.kernel_updates(snapshot)
    if not kern_checks:
        # Nothing to compare, so say why rather than reporting nothing.
        failure = snapshot["sources"]["kernel"].get("failure") or "unreadable"
        status = "unsupported" if failure == "missing_program" else "failed"
        kern_checks = [Check("updates.kernel", status, failure)]
    findings += kern_findings
    checks += kern_checks

    system_units = (
        _merged_units(snapshot, "system")
        if not snapshot["sources"]["system_units"].get("failure")
        else {}
    )
    exposure_findings, exposure_checks = _judge_exposure(snapshot, system_units)
    findings += exposure_findings
    checks += exposure_checks

    errors: tuple[str, ...] = ()
    code = contract.EXIT_OK
    if not any(check.status == "ran" for check in checks):
        status = "error"
        if checks and all(check.reason == "missing_program" for check in checks):
            errors = ("Required systemd tools aren't installed, and /proc couldn't be read.",)
            code = contract.EXIT_MISSING_CAPABILITY
        else:
            errors = ("Services and running programs couldn't be checked on this machine.",)
            code = contract.EXIT_FAILED
    elif any(check.status != "ran" for check in checks):
        status = "partial"
    else:
        status = "ok"

    sources = tuple(
        {
            "id": name,
            "argv": source.get("argv", []),
            "exit_code": source.get("exit_code"),
            "truncated": bool(source.get("truncated")),
        }
        for name, source in sorted(snapshot["sources"].items())
        if isinstance(source, dict)
    )
    return Report(
        "system",
        "services",
        status,
        snapshot["host"],
        sources,
        tuple(checks),
        tuple(findings),
        errors,
        version,
        str(snapshot.get("collected_at", "")),
        code,
    )
