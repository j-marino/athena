"""Why a boot takes as long as it does.

Collecting and judging are separate. collect() reads the system into a snapshot, and report() is
a pure function of that snapshot, so a saved snapshot always gives exactly the same answer.
"""

import json
import re
from datetime import UTC, datetime

from athena import contract
from athena.contract import Action, Check, Evidence, Finding, Report
from athena.domains.system import host as system_host
from athena.safety import probe

SNAPSHOT_SCHEMA = "athena.snapshot/0"
DOMAIN = "system"
TIME_COMMAND = ("systemd-analyze", "time", "--no-pager")
BLAME_COMMAND = ("systemd-analyze", "blame", "--no-pager", "--json=short")
BLAME_TEXT_COMMAND = ("systemd-analyze", "blame", "--no-pager")
CHAIN_COMMAND = ("systemd-analyze", "critical-chain", "--no-pager")
# A boot under this has nothing worth digging into, so nothing is flagged.
SLOW_BOOT_SECONDS = 20.0
SLOW_UNIT_SECONDS = 5.0
MAX_SLOW_UNITS = 3
# Units the boot really waited for, as systemd shows them: name, then @start and +how long.
_CHAIN_UNIT = re.compile(r"([A-Za-z0-9][A-Za-z0-9:_.@\\-]*\.[a-z]+)\s+[@+]")
_SAFE_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@-]{0,200}")
_PHASE = re.compile(r"((?:\d+(?:\.\d+)?(?:min|ms|s)\s*)+)\((\w+)\)")
_PART = re.compile(r"(\d+(?:\.\d+)?)(h|min|ms|us|s)")
_UNITS = {"h": 3600.0, "min": 60.0, "s": 1.0, "ms": 0.001, "us": 0.000001}
_BLAME_ROW = re.compile(r"^\s*((?:\d+(?:\.\d+)?(?:h|min|ms|us|s)\s+)+)(\S+)\s*$", re.M)
PHASES = {
    "firmware": (
        "Firmware",
        "the BIOS or UEFI, before Linux is involved. Look in its settings for a fast boot option, "
        "and for devices or network boot it checks that you don't use.",
    ),
    "loader": (
        "The boot loader",
        "usually GRUB. A long time here is often its menu countdown, which can be shortened.",
    ),
    "kernel": (
        "The kernel",
        "Linux starting and finding hardware. This is usually quick. If it isn't, read the start "
        "of 'journalctl -k -b' for delays.",
    ),
    "initrd": (
        "The initrd",
        "the small early system that finds and mounts your real disk. A long time here often "
        "means a disk being unlocked, or waiting for a device.",
    ),
    "userspace": (
        "Userspace",
        "your services starting. The slowest ones are worth a look.",
    ),
}


def collect() -> dict:
    """Read the system. This is the only part that touches it."""
    sources = {
        "time": probe.run(TIME_COMMAND),
        "blame": probe.run(BLAME_COMMAND),
        "chain": probe.run(CHAIN_COMMAND),
    }
    blame = sources["blame"]
    # Older systemd, like Debian 13's, has no JSON output for blame.
    if blame.failure != "missing_program" and (not blame.ok or not blame.stdout.strip()):
        sources["blame"] = probe.run(BLAME_TEXT_COMMAND)
    return {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "boot",
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": system_host.describe(),
        "sources": {
            name: {
                "argv": list(result.argv),
                "exit_code": result.exit_code,
                "failure": result.failure,
                "stdout": result.stdout,
                "truncated": result.truncated,
            }
            for name, result in sources.items()
        },
    }


class BadSnapshot(ValueError):
    """A saved snapshot can't be used."""


def check_snapshot(data: object) -> dict:
    """A snapshot from a file could hold anything, so its shape is checked before it's used."""
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot("This isn't an Athena snapshot of a boot.")
    sources = data.get("sources")
    if data.get("kind") != "boot" or not isinstance(sources, dict):
        raise BadSnapshot("This snapshot isn't of a boot.")
    for name in ("time", "blame", "chain"):
        source = sources.get(name)
        if not isinstance(source, dict) or not isinstance(source.get("stdout"), str):
            raise BadSnapshot(f"This snapshot is missing its {name} data.")
    if not isinstance(data.get("host"), dict):
        raise BadSnapshot("This snapshot doesn't say which system it's from.")
    return data


def seconds_of(text: str) -> float:
    """Turn systemd's durations, like 1min 3.2s or 685ms, into seconds."""
    return round(sum(float(value) * _UNITS[unit] for value, unit in _PART.findall(text)), 3)


def parse_phases(text: str) -> dict[str, float]:
    return {name: seconds_of(value) for value, name in _PHASE.findall(text) if name in PHASES}


def parse_blame(text: str) -> list[tuple[str, float]]:
    """Each unit and how long it took to start, slowest first, or nothing if it can't be read."""
    try:
        rows = json.loads(text)
    except ValueError:
        units = [(unit, seconds_of(value)) for value, unit in _BLAME_ROW.findall(text)]
    else:
        units = []
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and isinstance(row.get("unit"), str):
                microseconds = row.get("time")
                if isinstance(microseconds, int | float):
                    units.append((row["unit"], round(microseconds / 1_000_000, 3)))
    return sorted(units, key=lambda unit: (-unit[1], unit[0]))


def parse_chain(text: str) -> set[str]:
    return set(_CHAIN_UNIT.findall(text))


def _boot_findings(phases: dict[str, float]) -> list[Finding]:
    total = round(sum(phases.values()), 3)
    metrics = tuple(
        Evidence("time", "metric", f"{name}_seconds", value, "s") for name, value in phases.items()
    )
    summary = ", ".join(f"{name} {value:.1f} s" for name, value in phases.items())
    found = [
        Finding(
            "sys.boot.total",
            "boot",
            DOMAIN,
            "info",
            "certain",
            "Measured by systemd for this boot.",
            f"This boot took {total:.1f} s",
            f"Split into: {summary}. It runs in that order, one stage after another.",
            metrics,
            (Action("repeat", "See these numbers yourself", TIME_COMMAND),),
            ("boot-phases",),
        )
    ]
    if total >= SLOW_BOOT_SECONDS:
        name, value = max(phases.items(), key=lambda item: item[1])
        label, meaning = PHASES[name]
        found.append(
            Finding(
                "sys.boot.slow_phase",
                f"boot:{name}",
                DOMAIN,
                "low",
                "certain",
                "Measured by systemd for this boot.",
                f"{label} took the longest: {value:.1f} s of {total:.1f} s",
                f"This stage is {meaning}",
                metrics,
                (),
                ("boot-phases",),
            )
        )
    return found


def _unit_findings(units: list[tuple[str, float]], chain: set[str]) -> list[Finding]:
    """Slow units the boot really waited for.

    A unit that's merely slow isn't a boot problem. blame also lists jobs started later by timers,
    like fstrim, and devices that only show when hardware appeared. The critical chain is what the
    boot waited on, so a unit has to be on it to be blamed.
    """
    work = [(unit, value) for unit, value in units if value >= SLOW_UNIT_SECONDS and unit in chain]
    found = []
    for unit, value in work[:MAX_SLOW_UNITS]:
        safe = _SAFE_UNIT.fullmatch(unit) is not None
        actions = (
            (Action("status", "See what it does", ("systemctl", "status", unit)),) if safe else ()
        )
        found.append(
            Finding(
                "sys.boot.slow_unit",
                f"unit:{unit}",
                DOMAIN,
                "low",
                "likely",
                "systemd measured this, and it was on the chain the boot waited for.",
                f"Your boot waited {value:.1f} s for {unit}",
                "It's on the chain of units your boot waited for. The time is how long it took, "
                "not how much work it did, so check what it's for before changing anything.",
                (
                    Evidence("blame", "metric", "start_seconds", value, "s"),
                    Evidence("blame", "excerpt", text=unit, trust="external"),
                ),
                actions,
                ("boot-phases",),
                True,
            )
        )
    return found


def report(snapshot: dict, version: str = "") -> Report:
    """Judge a snapshot. It reads nothing else, not even the clock."""
    time_source = snapshot["sources"]["time"]
    blame_source = snapshot["sources"]["blame"]
    checks: list[Check] = []
    findings: list[Finding] = []
    phases = parse_phases(time_source["stdout"]) if not time_source.get("failure") else {}
    if phases:
        checks.append(Check("sys.boot.phases", "ran"))
        findings += _boot_findings(phases)
    else:
        checks.append(Check("sys.boot.phases", *_skipped(time_source)))
    chain_source = snapshot["sources"]["chain"]
    units = parse_blame(blame_source["stdout"]) if not blame_source.get("failure") else []
    chain = parse_chain(chain_source["stdout"]) if not chain_source.get("failure") else set()
    if units and chain:
        checks.append(Check("sys.boot.units", "ran"))
        findings += _unit_findings(units, chain)
    elif units:
        checks.append(Check("sys.boot.units", *_skipped(chain_source)))
    else:
        checks.append(Check("sys.boot.units", *_skipped(blame_source)))
    missing = all(check.reason == "missing_program" for check in checks)
    errors: tuple[str, ...] = ()
    if missing:
        errors = ("This system doesn't have systemd-analyze, so boot times can't be read.",)
    elif not findings:
        errors = ("systemd couldn't report boot times. The boot may not have finished yet.",)
    status = (
        "error" if not findings else ("partial" if len(findings) and _any_bad(checks) else "ok")
    )
    code = contract.EXIT_OK
    if missing:
        code = contract.EXIT_MISSING_CAPABILITY
    elif not findings:
        code = contract.EXIT_FAILED
    return Report(
        "system",
        "boot",
        status,
        snapshot["host"],
        tuple(
            {
                "id": name,
                "argv": source.get("argv", []),
                "exit_code": source.get("exit_code"),
                "truncated": bool(source.get("truncated")),
            }
            for name, source in sorted(snapshot["sources"].items())
        ),
        tuple(checks),
        tuple(findings),
        errors,
        version,
        str(snapshot.get("collected_at", "")),
        code,
    )


def _skipped(source: dict) -> tuple[str, str]:
    reason = source.get("failure") or "unreadable"
    return ("unsupported" if reason == "missing_program" else "failed"), reason


def _any_bad(checks: list[Check]) -> bool:
    return any(check.status != "ran" for check in checks)
