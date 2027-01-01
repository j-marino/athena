"""Judges a fleet snapshot. Pure: same snapshot, same report, and no clock read.

A machine that hasn't reported is never called fine. It's listed as not checked.
"""

from athena import contract
from athena.contract import Action, Check, Evidence, Finding, Report
from athena.domains.fleet.topology import SOLO

STALE_SECONDS = 2 * 86400
# Tailscale runs there, but Athena's checks are for Linux.
PASSIVE = ("windows", "android", "ios", "macos", "tvos")


def _ago(seconds: int) -> str:
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = seconds // size
            return f"{count} {name}{'s' if count != 1 else ''} ago"
    return "just now"


def _gigabytes(megabytes: float) -> str:
    return f"{megabytes / 1024:.1f} GB"


def _finding(rule, node, severity, title, detail, *actions, metrics=()) -> Finding:
    name = Evidence("tailscale", "excerpt", "name", text=node["name"], trust="external")
    return Finding(
        f"fleet.{rule}",
        node["id"],
        "fleet",
        severity,
        "certain",
        "Read from Tailscale, or reported by the machine itself.",
        title.format(name=node["name"]),
        detail,
        (name, *(Evidence("checkin", "metric", *metric) for metric in metrics)),
        tuple(actions),
        contains_external_text=True,
    )


def _health(node: dict, seen: dict, now: int) -> list[Finding]:
    """What's wrong on a machine, by its own newest check-in."""
    found = []
    age = max(0, now - seen["published_at"])
    when = f"It reported this {_ago(age)}."
    if age > STALE_SECONDS:
        found.append(
            _finding(
                "checkin_old",
                node,
                "low",
                "{name} last reported " + _ago(age),
                "What's below may be out of date. Its timer may be off, or it may have been off or "
                "away from the tailnet. Check on that machine with this command.",
                Action("timer", "See whether its timer is on", ("athena", "fleet", "timer")),
            )
        )
    disk = seen.get("disk_root_pct")
    if disk is not None and disk >= 90:
        found.append(
            _finding(
                "disk_full",
                node,
                "high" if disk >= 95 else "medium",
                "{name}'s main disk is " + f"{disk:g}% full",
                f"{when} Updates, logs and databases fail when a disk fills up. On that machine, "
                "see what takes the space, starting with the system logs.",
                Action(
                    "logs", "On that machine: how big the logs are", ("journalctl", "--disk-usage")
                ),
                metrics=(("disk_root_pct", disk, "%"),),
            )
        )
    units = seen.get("failed_units")
    if units:
        found.append(
            _finding(
                "failed_units",
                node,
                "medium",
                "{name} has " + f"{units:g} failed service{'s' if units != 1 else ''}",
                f"{when} Something that should be running there isn't. Its names stay on that "
                "machine, so list them there.",
                Action("failed", "On that machine: list them", ("systemctl", "--failed")),
                metrics=(("failed_units", units),),
            )
        )
    if seen.get("restart_needed"):
        found.append(
            _finding(
                "restart_needed",
                node,
                "low",
                "{name} needs a restart to finish updating",
                f"{when} Until then it still runs the old version of what was updated, which may "
                "include security fixes. Restart it when nobody is using it.",
            )
        )
    total, free = seen.get("mem_total_mb"), seen.get("mem_available_mb")
    if total and free is not None and free / total < 0.05:
        found.append(
            _finding(
                "low_memory",
                node,
                "medium",
                "{name} is nearly out of memory",
                f"{when} {_gigabytes(free)} of {_gigabytes(total)} was available. Programs there "
                "may be slow or get stopped. See what uses the most on that machine.",
                Action("memory", "On that machine", ("athena", "system", "bottlenecks")),
                metrics=(("mem_available_mb", free, "MB"),),
            )
        )
    if seen.get("isa_level") == 1:
        found.append(
            _finding(
                "old_cpu",
                node,
                "info",
                "{name} has an x86-64-v1 processor",
                "Programs and Python wheels built for SSE4.2 or AVX crash there with 'illegal "
                "instruction'. Look for x86-64-v1 builds, or build from source.",
            )
        )
    if not [item for item in found if item.severity != "info"]:
        parts = [f"{seen['os_id']} {seen.get('os_version', '')}".strip()] if "os_id" in seen else []
        if disk is not None:
            parts.append(f"main disk {disk:g}% full")
        if total and free is not None:
            parts.append(f"{_gigabytes(free)} of {_gigabytes(total)} memory available")
        if units == 0:
            parts.append("no failed services")
        found.append(
            _finding(
                "reported",
                node,
                "info",
                "{name} reported no problems",
                f"{when} {', '.join(parts) or 'It gave no numbers'}. Only what it reports is "
                "covered: disk space, memory, failed services and a pending restart.",
            )
        )
    return found


def judge(snapshot: dict, version: str = "", node_id: str | None = None) -> Report:
    """The whole fleet, or one machine with `node_id`."""
    findings, checks = [], []
    if snapshot["mode"] == "solo":
        checks.append(Check("fleet.topology", "skipped", snapshot["reason"]))
        why = SOLO.get(snapshot["reason"], "There's no tailnet to read")
        findings.append(
            Finding(
                "fleet.solo",
                "tailnet",
                "fleet",
                "info",
                "certain",
                "Asked Tailscale on this machine.",
                f"Solo mode: {why}",
                "Athena shows only this machine, and everything else in it works as usual. To see "
                "your other machines, install Tailscale and sign in on each. The command shows "
                "whether it's connected.",
                actions=(Action("status", "See Tailscale's state", ("tailscale", "status")),),
            )
        )
    else:
        checks.append(Check("fleet.topology", "ran"))
    for node in snapshot["nodes"]:
        if node_id and node["id"] != node_id:
            continue
        check_id = f"fleet.checkin.{node['id']}"
        if not node["online"] and not node["self"]:
            findings.append(
                _finding(
                    "offline",
                    node,
                    "info",
                    "{name} is offline",
                    "Tailscale can't reach it now. That's normal for a phone or a laptop that's "
                    "asleep. For a server, check its power and network.",
                )
            )
        seen = snapshot["checkins"].get(node["id"])
        if node["online"] and not node["self"] and not seen:
            findings.append(
                _finding(
                    "online",
                    node,
                    "info",
                    "{name} is online",
                    "Tailscale can reach it. That says nothing about how it's doing.",
                )
            )
        if seen:
            checks.append(Check(check_id, "ran"))
            findings += _health(node, seen, snapshot["now"])
        elif node["os"] in PASSIVE:
            checks.append(Check(check_id, "unsupported", "passive_only"))
        elif node["id"] in snapshot["rejected"]:
            checks.append(Check(check_id, "failed", "bad_checkin"))
        else:
            checks.append(Check(check_id, "skipped", "no_checkin"))
    return Report(
        "fleet",
        "status",
        "partial" if any(c.status in ("skipped", "failed") for c in checks) else "ok",
        {"mode": snapshot["mode"], "machines": len(snapshot["nodes"])},
        ({"id": "tailscale", "argv": ["tailscale", "status", "--json"]},),
        tuple(checks),
        tuple(findings),
        version=version,
        collected_at=str(snapshot["now"]),
        exit_code=contract.EXIT_OK,
    )
