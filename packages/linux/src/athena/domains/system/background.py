"""The optional job that runs now and then: it warns about changes, and keeps boot history.

Off unless you turn it on. No Athena process stays running: systemd starts this about once an hour,
it reads a little, compares, and exits. It only reads your system, and it never blocks or changes
anything. It imports no interface code, so each run stays small.

What's kept, in a file only you can read: fingerprints of SSH keys, account names, listening port
numbers, and boot times by day. Never network names, addresses, or the text of logs.
"""

import json
import os
import shutil
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from athena.core import settings
from athena.domains.system import boot as boot_checks
from athena.domains.system.overview import activity, collect, rules
from athena.safety import probe

FORMAT = 1
MAX_BOOTS = 60
MAX_WARNINGS = 50
MIN_BOOTS_FOR_TREND = 4
SLOWER_SECONDS = 5.0
SLOWER_SHARE = 1.25
NOTIFY_SEVERITIES = ("high", "medium")
# Only what a check needs, so a run stays well under its budget.
TICK_COMMANDS = ("listening", "passwd", "group", "log_ssh", "log_sudo", "connections", "wifi")


def state_dir() -> Path:
    return settings.data_dir() / "background"


def state_file() -> Path:
    return state_dir() / "state.json"


def next_warning_file() -> Path:
    """Read by the shell hook, and shown above the first prompt of the next terminal."""
    return state_dir() / "next-warning"


def new_state() -> dict:
    return {"format": FORMAT, "baseline": None, "boots": [], "warnings": [], "last_boot": ""}


def load_state() -> dict:
    try:
        data = json.loads(state_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return new_state()
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        return new_state()
    return {**new_state(), **data}


def _write_private(file: Path, text: str) -> None:
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temporary = tempfile.mkstemp(dir=file.parent, prefix=f".{file.name}.")
    with os.fdopen(handle, "w", encoding="utf-8") as output:
        output.write(text)
    os.chmod(temporary, 0o600)
    os.replace(temporary, file)


def save_state(state: dict) -> None:
    _write_private(state_file(), json.dumps(state, indent=1, sort_keys=True))


def read_machine() -> dict:
    """The narrow snapshot a run compares. It's the same shape as the overview's."""
    sources = {}
    for name in collect.COMMANDS:
        if name in TICK_COMMANDS:
            result = probe.run(collect.COMMANDS[name], 10)
            sources[name] = {"exit_code": result.exit_code, "failure": result.failure}
            sources[name]["stdout"] = result.stdout
        else:
            sources[name] = {"exit_code": None, "failure": "not_asked", "stdout": ""}
    snapshot = {
        "schema": collect.SNAPSHOT_SCHEMA,
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "sources": sources,
        "authorized_keys": collect.read_keys(Path.home() / ".ssh" / "authorized_keys"),
        "trusted_networks": collect.trusted_networks(),
    }
    snapshot["user"] = collect._user_name(sources)
    return snapshot


def facts_of(snapshot: dict) -> dict:
    """What's compared between runs, reduced to what can safely be kept."""
    groups = activity_groups(snapshot["sources"]["group"]["stdout"])
    logins = sorted(_login_accounts(snapshot["sources"]["passwd"]["stdout"]))
    failures, _names, accepted = activity.ssh_attempts(snapshot["sources"]["log_ssh"]["stdout"])
    sudo_lines = snapshot["sources"]["log_sudo"]["stdout"].splitlines()
    keys = snapshot.get("authorized_keys") or []
    return {
        "keys": sorted(str(key.get("fingerprint", "")) for key in keys),
        "accounts": logins,
        "admins": sorted({name for group in rules._ADMIN_GROUPS for name in groups.get(group, [])}),
        "ports": sorted(
            {port for proto, _address, port in rules._listening(snapshot) if proto == "tcp"}
        ),
        "failed_logins": sum(failures.values()),
        "logins_after_failures": sum(1 for _m, _u, where in accepted if where in failures),
        "failed_sudo": len([line for line in sudo_lines if line.strip()]),
        "exposed_wifi": rules._on_public_network(snapshot),
    }


def activity_groups(text: str) -> dict[str, list[str]]:
    return rules._members(text)


def _login_accounts(text: str) -> list[str]:
    found = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 7 and not fields[6].endswith(("nologin", "false", "sync", "halt")):
            if fields[2] == "0" or (fields[2].isdecimal() and 1000 <= int(fields[2]) < 60000):
                found.append(fields[0])
    return found


@dataclass(frozen=True)
class Warning:
    rule: str
    severity: str
    title: str
    detail: str
    # Text for a notification. It holds no names from your system, since anyone can see the screen.
    notice: str = ""


def changes(before: dict, now: dict) -> list[Warning]:
    """What changed since last time. Pure, so the same two inputs give the same warnings."""
    found: list[Warning] = []

    def added(name: str) -> list[str]:
        return sorted(set(now.get(name, [])) - set(before.get(name, [])))

    def more(name: str) -> int:
        # Logs roll off the end of the window, so a lower count just means no news.
        return max(0, now.get(name, 0) - before.get(name, 0))

    keys = added("keys")
    if keys:
        found.append(
            Warning(
                "watch.new_ssh_key",
                "high",
                f"{len(keys)} new SSH key{'s' if len(keys) != 1 else ''} can log in as you",
                "Whoever holds it can log in. If you didn't add it, remove it from "
                "~/.ssh/authorized_keys and find out how it got there. See: athena overview ssh",
                "A new SSH key can log in as you.",
            )
        )
    accounts = added("accounts")
    if accounts:
        found.append(
            Warning(
                "watch.new_account",
                "high",
                f"New account that can log in: {', '.join(accounts)}",
                "If you didn't add it, look into this. Someone may be keeping a way back in. "
                "See: athena overview accounts",
                "A new account that can log in has appeared.",
            )
        )
    admins = added("admins")
    if admins:
        found.append(
            Warning(
                "watch.new_admin",
                "high",
                f"Now able to become root: {', '.join(admins)}",
                "If you didn't do this, look into it. See: athena overview accounts",
                "An account has just been given root access.",
            )
        )
    if more("logins_after_failures"):
        found.append(
            Warning(
                "watch.login_after_failures",
                "high",
                "A login worked after failed tries from the same address",
                "It could be you, after mistyping. If it wasn't, someone may have got in. "
                "See: athena overview activity",
                "A login worked after failed tries from the same address.",
            )
        )
    tries = more("failed_logins")
    if tries:
        found.append(
            Warning(
                "watch.failed_logins",
                "medium" if tries >= activity.MANY_FAILURES else "low",
                f"{tries} new failed SSH logins",
                "Someone or something tried to log in over SSH and failed. See: "
                "athena overview activity",
                f"{tries} new failed SSH logins.",
            )
        )
    sudo = more("failed_sudo")
    if sudo:
        found.append(
            Warning(
                "watch.failed_sudo",
                "low",
                f"{sudo} new failed attempts to use sudo",
                "Usually a mistyped password. If it wasn't you, look into it.",
                f"{sudo} new failed sudo attempts.",
            )
        )
    ports = added("ports")
    if ports:
        found.append(
            Warning(
                "watch.new_port",
                "low",
                f"Something new is listening beyond this machine: {' '.join(ports)}",
                "Often a program you just started. If you don't recognise it, see: "
                "athena overview ports",
                "Something new is listening for connections.",
            )
        )
    if now.get("exposed_wifi") and not before.get("exposed_wifi"):
        found.append(
            Warning(
                "watch.open_wifi",
                "medium",
                "You've joined Wi-Fi with no real encryption",
                "Anyone nearby can read what isn't encrypted by the site or app. "
                "See: athena overview network",
                "You've joined Wi-Fi with no real encryption.",
            )
        )
    return found


def record_warnings(state: dict, found: list[Warning], when: str) -> None:
    for warning in found:
        state["warnings"].append({**asdict(warning), "when": when})
    state["warnings"] = state["warnings"][-MAX_WARNINGS:]


def line_for(warnings: list[Warning]) -> str:
    worst = sorted(warnings, key=lambda w: ("high", "medium", "low").index(w.severity))[0]
    more = f" (and {len(warnings) - 1} more)" if len(warnings) > 1 else ""
    return f"athena warning: {worst.title}{more}. See: athena background warnings"[:240]


def notify(warnings: list[Warning]) -> None:
    """A desktop notification for what matters. Fixed text only, with no names from your system."""
    serious = [w for w in warnings if w.severity in NOTIFY_SEVERITIES]
    if not serious or settings.get("background_notify", True) is False:
        return
    probe.notify("Athena", serious[0].notice)


# ---- Boot history


def boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


def read_boot(day: str, failed: int | None) -> dict | None:
    """This boot's times. None if it hasn't finished, so the next run tries again."""
    result = probe.run(boot_checks.TIME_COMMAND, 10)
    phases = boot_checks.parse_phases(result.stdout) if result.ok else {}
    if not phases:
        return None
    total = round(sum(phases.values()), 3)
    return {"day": day, "total": total, "phases": phases, "failed_services": failed}


def failed_services() -> int | None:
    result = probe.run(("systemctl", "--failed", "--output=json", "--no-pager"), 10)
    try:
        return len(json.loads(result.stdout)) if result.ok else None
    except ValueError:
        return None


def trend(boots: list[dict]) -> str:
    """The latest boot against the ones before it, in words, only when there's enough to say so."""
    if len(boots) < MIN_BOOTS_FOR_TREND:
        return ""
    earlier = sorted(boot["total"] for boot in boots[:-1])[-30:]
    usual = earlier[len(earlier) // 2]
    latest = boots[-1]["total"]
    if latest >= usual + SLOWER_SECONDS and latest >= usual * SLOWER_SHARE:
        return f"Your last boot took {latest - usual:.0f} s longer than your usual {usual:.0f} s."
    if latest <= usual - SLOWER_SECONDS:
        return f"Your last boot was {usual - latest:.0f} s faster than your usual {usual:.0f} s."
    return f"Your last boot was about your usual {usual:.0f} s."


def slowest_change(boots: list[dict]) -> str:
    """Which stage grew most against the usual, so a slowdown points somewhere."""
    if len(boots) < MIN_BOOTS_FOR_TREND:
        return ""
    latest = boots[-1]["phases"]
    best, grew = "", 0.0
    for name, value in latest.items():
        earlier = sorted(boot["phases"].get(name, 0.0) for boot in boots[:-1])
        change = value - earlier[len(earlier) // 2]
        if change > grew:
            best, grew = name, change
    return f"Most of that is the {best} stage, up {grew:.0f} s." if grew >= SLOWER_SECONDS else ""


def tick(now: datetime | None = None, read=read_machine, send=notify) -> list[Warning]:
    """One run. The first only records how things are, since nothing has changed yet."""
    now = now or datetime.now(UTC)
    state = load_state()
    snapshot = read()
    facts = facts_of(snapshot)
    found: list[Warning] = []
    if state["baseline"] is not None:
        found = changes(state["baseline"], facts)
    state["baseline"] = facts
    this_boot = boot_id()
    if this_boot and this_boot != state.get("last_boot"):
        record = read_boot(now.date().isoformat(), failed_services())
        if record:
            state["boots"] = [*state["boots"], record][-MAX_BOOTS:]
            state["last_boot"] = this_boot
    if found:
        record_warnings(state, found, now.isoformat(timespec="seconds"))
        _write_private(next_warning_file(), line_for(found) + "\n")
        send(found)
    save_state(state)
    return found


def forget() -> None:
    state_file().unlink(missing_ok=True)
    next_warning_file().unlink(missing_ok=True)


# ---- The systemd units


SERVICE = """\
[Unit]
Description=Athena: check for changes and record boot times
ConditionPathExists={python}

[Service]
Type=oneshot
ExecStart={python} -m athena.domains.system.background tick
Nice=19
IOSchedulingClass=idle
MemoryMax=128M
TimeoutStartSec=60s
NoNewPrivileges=yes
"""
TIMER = """\
[Unit]
Description=Athena: run a small check about once an hour

[Timer]
OnStartupSec=2min
OnUnitActiveSec=1h
AccuracySec=15min

[Install]
WantedBy=timers.target
"""
UNIT_NAME = "athena-tick"


def unit_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "systemd" / "user"


def write_units(python: str | None = None) -> tuple[Path, Path]:
    python = python or sys.executable
    folder = unit_dir()
    folder.mkdir(parents=True, exist_ok=True)
    service = folder / f"{UNIT_NAME}.service"
    timer = folder / f"{UNIT_NAME}.timer"
    service.write_text(SERVICE.format(python=python), encoding="utf-8")
    timer.write_text(TIMER, encoding="utf-8")
    return service, timer


def remove_units() -> None:
    for suffix in ("service", "timer"):
        (unit_dir() / f"{UNIT_NAME}.{suffix}").unlink(missing_ok=True)


def have_systemd() -> bool:
    return shutil.which("systemctl") is not None


if __name__ == "__main__" and sys.argv[1:] == ["tick"]:
    tick()
