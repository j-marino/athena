"""What's holding this machine back right now, measured over a few seconds.

It reads the kernel's own counters twice and compares them, so nothing is run. Pressure says whether
anything actually had to wait. High use with no waiting isn't a problem, it's just work.
"""

import os
import re
import time
from datetime import UTC, datetime
from pathlib import Path

from athena import contract
from athena.contract import Check, Evidence, Finding, Report
from athena.domains.system import host as system_host

SNAPSHOT_SCHEMA = "athena.bottleneck-snapshot/0"
DOMAIN = "system"
DEFAULT_WINDOW = 3.0
MIN_WINDOW, MAX_WINDOW = 1.0, 30.0
TOP = 5
BUSY_DISK = 80.0
_WHOLE_DISK = re.compile(r"^(?:nvme\d+n\d+|sd[a-z]+|vd[a-z]+|mmcblk\d+|xvd[a-z]+)$")
PRESSURE_LIMITS = {"cpu": (30.0, 60.0), "memory": (5.0, 20.0), "io": (20.0, 50.0)}
PRESSURE_KIND = {"cpu": "some", "memory": "full", "io": "some"}
ADVICE = {
    "cpu": "Programs keep waiting for a turn on the processor. See what's using it below.",
    "memory": "Programs keep stalling while memory is found for them. Close something large.",
    "io": "Programs keep waiting for the disk, which often feels like everything being slow.",
}
LABELS = {"cpu": "CPU", "memory": "Memory", "io": "Disk"}


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _processes() -> dict[str, tuple[str, int]]:
    """Each process's name and the CPU ticks it has used. One that's gone is simply skipped."""
    found = {}
    for entry in os.scandir("/proc"):
        if entry.name.isdecimal():
            text = _read(f"/proc/{entry.name}/stat")
            left, right = text.find("("), text.rfind(")")
            fields = text[right + 2 :].split() if right > 0 else []
            if len(fields) > 12:
                found[entry.name] = (text[left + 1 : right], int(fields[11]) + int(fields[12]))
    return found


def _sample() -> dict:
    return {
        "time": time.monotonic(),
        "stat": _read("/proc/stat").partition("\n")[0],
        "diskstats": _read("/proc/diskstats"),
        "processes": _processes(),
    }


def collect(window: float = DEFAULT_WINDOW, sleep=time.sleep) -> dict:
    """Measure over a short window. It only reads the kernel's counters."""
    window = max(MIN_WINDOW, min(window, MAX_WINDOW))
    first = _sample()
    sleep(window)
    second = _sample()
    return {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "bottlenecks",
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": system_host.describe(),
        "seconds": round(second["time"] - first["time"], 3),
        "ticks_per_second": os.sysconf("SC_CLK_TCK"),
        "cpus": os.cpu_count() or 1,
        "first": first,
        "second": second,
        "pressure": {name: _read(f"/proc/pressure/{name}") for name in PRESSURE_LIMITS},
        "meminfo": _read("/proc/meminfo"),
    }


class BadSnapshot(ValueError):
    """A saved snapshot can't be used."""


def check_snapshot(data: object) -> dict:
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot("This isn't an Athena bottleneck snapshot.")
    for name in ("first", "second", "pressure", "host"):
        if not isinstance(data.get(name), dict):
            raise BadSnapshot(f"This snapshot is missing {name}.")
    return data


def cpu_busy(first: str, second: str) -> float | None:
    """How busy all CPUs were between two readings, as a percentage."""
    try:
        a = [int(value) for value in first.split()[1:]]
        b = [int(value) for value in second.split()[1:]]
    except ValueError:
        return None
    if len(a) < 5 or len(a) != len(b):
        return None
    deltas = [y - x for x, y in zip(a, b, strict=True)]
    total = sum(deltas[:8])
    idle = deltas[3] + deltas[4]
    return round(100 * (total - idle) / total, 1) if total > 0 else None


def disks_busy(first: str, second: str, seconds: float) -> dict[str, float]:
    """How much of the time each whole disk was working."""

    def ticks(text: str) -> dict[str, int]:
        found = {}
        for line in text.splitlines():
            fields = line.split()
            if len(fields) > 12 and _WHOLE_DISK.match(fields[2]) and fields[12].isdecimal():
                found[fields[2]] = int(fields[12])
        return found

    before, after = ticks(first), ticks(second)
    window = max(seconds, 0.001) * 1000
    return {
        name: round(min(100.0, 100 * (after[name] - before[name]) / window), 1)
        for name in after
        if name in before
    }


def top_programs(snapshot: dict) -> list[tuple[str, float]]:
    """Programs by CPU used in the window, as a share of one CPU, adding up their processes."""
    per_second = max(snapshot.get("ticks_per_second", 100), 1) * max(snapshot["seconds"], 0.001)
    first = snapshot["first"]["processes"]
    totals: dict[str, float] = {}
    for pid, (name, ticks) in snapshot["second"]["processes"].items():
        before = first.get(pid, (name, ticks))[1]
        used = 100 * max(ticks - before, 0) / per_second
        if used > 0:
            totals[name] = totals.get(name, 0) + used
    ranked = sorted(totals.items(), key=lambda item: (-item[1], item[0]))
    return [(name, round(share, 1)) for name, share in ranked[:TOP]]


def _pressure(text: str, kind: str) -> float | None:
    match = re.search(rf"^{kind} .*\bavg10=([0-9.]+)", text, re.M)
    return float(match[1]) if match else None


def report(snapshot: dict, version: str = "") -> Report:
    """Judge two readings. It reads nothing else, not even the clock."""
    findings: list[Finding] = []
    checks: list[Check] = []
    seconds = snapshot["seconds"]
    basis = f"Measured by the kernel over {seconds:.0f} seconds."
    waiting = []
    for name, (some_limit, serious) in PRESSURE_LIMITS.items():
        text = snapshot["pressure"].get(name, "")
        value = _pressure(text, PRESSURE_KIND[name]) if text else None
        if value is None:
            checks.append(Check(f"bottleneck.pressure_{name}", "unsupported", "not_in_this_kernel"))
            continue
        checks.append(Check(f"bottleneck.pressure_{name}", "ran"))
        if value >= some_limit:
            waiting.append(name)
            findings.append(
                Finding(
                    f"bottleneck.{name}",
                    f"pressure:{name}",
                    DOMAIN,
                    "high" if value >= serious else "medium",
                    "certain",
                    basis,
                    f"{LABELS[name]} is holding things up: {value:.0f}% of the last 10 seconds",
                    ADVICE[name],
                    (Evidence(f"pressure_{name}", "metric", "avg10", value, "%"),),
                    (),
                    ("pressure",),
                )
            )
    busy = cpu_busy(snapshot["first"].get("stat", ""), snapshot["second"].get("stat", ""))
    programs = top_programs(snapshot)
    listed = ", ".join(f"{name} {share:.0f}%" for name, share in programs) or "nothing noticeable"
    if busy is not None:
        checks.append(Check("bottleneck.cpu_use", "ran"))
        cpus = snapshot.get("cpus", 1)
        findings.append(
            Finding(
                "bottleneck.cpu_use",
                "cpu",
                DOMAIN,
                "info",
                "certain",
                basis,
                f"CPU was {busy:.0f}% busy, across {cpus} CPUs",
                f"Most active: {listed}. 100% here means one whole CPU, so a program can go over "
                "that if it uses several. Being busy isn't a problem unless something's waiting.",
                (Evidence("stat", "metric", "busy", busy, "%"),),
                (),
                ("pressure",),
                True,
            )
        )
    else:
        checks.append(Check("bottleneck.cpu_use", "failed", "unreadable"))
    disks = disks_busy(
        snapshot["first"].get("diskstats", ""), snapshot["second"].get("diskstats", ""), seconds
    )
    if disks:
        checks.append(Check("bottleneck.disks", "ran"))
        for name, value in sorted(disks.items()):
            if value >= BUSY_DISK:
                findings.append(
                    Finding(
                        "bottleneck.disk_busy",
                        f"disk:{name}",
                        DOMAIN,
                        "medium" if "io" in waiting else "low",
                        "certain",
                        basis,
                        f"{name} was busy {value:.0f}% of the time",
                        "On its own this may just be a large copy. It matters if things feel slow "
                        "at the same time.",
                    )
                )
    else:
        checks.append(Check("bottleneck.disks", "failed", "unreadable"))
    measured = all(
        check.status == "ran" for check in checks if check.id.startswith("bottleneck.pressure_")
    )
    if not waiting and measured:
        findings.append(
            Finding(
                "bottleneck.none",
                "bottleneck",
                DOMAIN,
                "info",
                "likely",
                basis + " A problem that comes and goes might not show in this window.",
                "Nothing was holding things up",
                "Programs weren't having to wait for the CPU, memory or disk in this window. If "
                "it felt slow at another time, run this again while it's happening.",
            )
        )
    bad = any(check.status != "ran" for check in checks)
    return Report(
        "system",
        "bottlenecks",
        "partial" if bad else "ok",
        snapshot["host"],
        (),
        tuple(checks),
        tuple(findings),
        (),
        version,
        str(snapshot.get("collected_at", "")),
        contract.EXIT_OK,
    )
