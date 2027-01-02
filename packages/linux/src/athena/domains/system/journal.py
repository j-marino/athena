"""This boot's warnings and errors, with lines that differ only in numbers grouped together.

collect() reads the journal into a snapshot, and report() is a pure function of that snapshot.
"""

import ipaddress
import json
import os
import re
from datetime import UTC, datetime

from athena import contract
from athena.contract import Action, Check, Evidence, Finding, Report
from athena.core.redact import redact_secrets
from athena.core.sanitize import agent_clean
from athena.domains.system import host as system_host
from athena.safety import probe

SNAPSHOT_SCHEMA = "athena.snapshot/0"
DOMAIN = "system"
CHECK = "sys.journal.warnings"
GROUPS_COMMAND = ("getent", "group")
LOG_GROUPS = {"wheel", "adm", "systemd-journal"}
MAX_ENTRIES = 4000
MAX_CLUSTERS = 100
MAX_SAMPLE = 240
# Masked in this order, so a UUID or a time isn't broken into numbers first.
_MASKS = (
    (re.compile(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b"), "<UUID>"),
    (
        re.compile(r"\b\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?)?"),
        "<NUM>",
    ),
    (re.compile(r"(?<![\w:])\d\d:\d\d:\d\d(?:\.\d+)?(?![\w:])"), "<NUM>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (re.compile(r"\b(?=[a-fA-F]*\d)(?=\d*[a-fA-F])[0-9a-fA-F]{8,}\b"), "<HEX>"),
)
_ADDRESS = re.compile(
    r"(?<![\w.])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]*:[0-9a-fA-F]*)"
)
_PATH = re.compile(r"(?<![\w<])/[^\s'\",;()\[\]]*\d[^\s'\",;()\[\]]*")
_NUMBER = re.compile(r"(?<![A-Za-z_\d])\d+(?:\.\d+)?(?![A-Za-z_\d])|(?<=[\[=#])\d+")
_IDENTIFIER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}")


def _address(match: re.Match) -> str:
    try:
        ipaddress.ip_address(match.group(0).rstrip("."))
    except ValueError:
        return match.group(0)
    return "<IP>" + ("." if match.group(0).endswith(".") else "")


def template(message: str) -> str:
    """The message with what changes from line to line masked out."""
    for pattern, replacement in _MASKS:
        message = pattern.sub(replacement, message)
    message = _ADDRESS.sub(_address, message)
    message = _PATH.sub(lambda m: re.sub(r"\d+", "<NUM>", m.group(0)), message)
    return _NUMBER.sub("<NUM>", message)


def is_log_reader() -> bool:
    """Whether this account sees the whole system's journal, not only its own."""
    if os.geteuid() == 0:
        return True
    mine = {os.getegid(), *os.getgroups()}
    result = probe.run(GROUPS_COMMAND)
    for line in result.stdout.splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[0] in LOG_GROUPS and fields[2].isdigit():
            if int(fields[2]) in mine:
                return True
    return False


def collect() -> dict:
    """Read the system. This is the only part that touches it."""
    result = probe.run(probe.JOURNAL_WARNINGS_ARGV)
    return {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "journal",
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": system_host.describe(),
        "log_reader": is_log_reader(),
        "sources": {
            "journal": {
                "argv": list(result.argv),
                "exit_code": result.exit_code,
                "failure": result.failure,
                "stdout": result.stdout,
                "truncated": result.truncated,
            }
        },
    }


class BadSnapshot(ValueError):
    """A saved snapshot can't be used."""


def check_snapshot(data: object) -> dict:
    """A snapshot from a file could hold anything, so its shape is checked before it's used."""
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot("This isn't an Athena snapshot of the journal.")
    sources = data.get("sources")
    if data.get("kind") != "journal" or not isinstance(sources, dict):
        raise BadSnapshot("This snapshot isn't of the journal.")
    source = sources.get("journal")
    if not isinstance(source, dict) or not isinstance(source.get("stdout"), str):
        raise BadSnapshot("This snapshot is missing its journal data.")
    if not isinstance(data.get("host"), dict):
        raise BadSnapshot("This snapshot doesn't say which system it's from.")
    return data


def field_text(value: object) -> str:
    """A journal field. journalctl gives odd bytes as a list of numbers, and huge ones as null."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and all(isinstance(b, int) and 0 <= b < 256 for b in value):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, list):
        return " ".join(field_text(item) for item in value[:4])
    return ""


def _one_line(text: str, limit: int) -> str:
    return " ".join(agent_clean(text, limit).split())


def entries(stdout: str, truncated: bool) -> list[dict]:
    lines = stdout.split("\n")
    if truncated and lines:
        lines.pop()  # Cut off part way, or empty after the last whole line.
    found = []
    for line in lines:
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(row, dict):
            found.append(row)
    return found


def cluster(rows: list[dict]) -> list[dict]:
    """Rows grouped by program and message shape, worst and most frequent first."""
    found: dict[tuple[str, str], dict] = {}
    for row in rows:
        name = field_text(row.get("SYSLOG_IDENTIFIER")) or field_text(row.get("_COMM")) or "unknown"
        name = _one_line(name, 64) or "unknown"
        message = field_text(row.get("MESSAGE")) or "(no message, or too long to show)"
        message = _one_line(redact_secrets(message[:4000]), 600)
        raw = field_text(row.get("PRIORITY"))
        priority = int(raw) if raw in set("01234567") else 4
        shape = template(message)
        item = found.get((name, shape))
        if item is None:
            # The journal is read newest first, so the first one seen is the latest.
            found[name, shape] = {
                "identifier": name,
                "template": shape[:MAX_SAMPLE],
                "sample": message[:MAX_SAMPLE],
                "latest": field_text(row.get("__REALTIME_TIMESTAMP")),
                "priority": priority,
                "count": 1,
            }
        else:
            item["count"] += 1
            item["priority"] = min(item["priority"], priority)
    return sorted(
        found.values(),
        key=lambda c: (c["priority"], -c["count"], c["identifier"], c["template"]),
    )


def _when(microseconds: str) -> str:
    try:
        stamp = datetime.fromtimestamp(int(microseconds) / 1_000_000, UTC)
    except (ValueError, OverflowError, OSError):
        return ""
    return stamp.isoformat(timespec="seconds")


def _finding(item: dict) -> Finding:
    priority, count, name = item["priority"], item["count"], item["identifier"]
    severity = "high" if priority <= 2 else "medium" if priority == 3 else "low"
    word = "a critical error" if priority <= 2 else "an error" if priority == 3 else "a warning"
    times = "once" if count == 1 else f"{count} times"
    actions = ()
    if _IDENTIFIER.fullmatch(name):
        argv = ("journalctl", "-b", "-p", "warning", "-t", name)
        actions = (Action("read", "Read these lines with what came around them", argv),)
    return Finding(
        "sys.journal.cluster",
        f"{name}:{item['template']}",
        DOMAIN,
        severity,
        "certain",
        "Counted from the journal of this boot.",
        f"{name} logged {word} {times}",
        f"Saw: {item['sample']}\n"
        "Means: lines differing only in numbers count as one. Many are harmless.",
        (
            Evidence("journal", "excerpt", "program", text=name, trust="external"),
            Evidence("journal", "excerpt", "latest_line", text=item["sample"], trust="external"),
            Evidence("journal", "excerpt", "pattern", text=item["template"], trust="external"),
            Evidence("journal", "metric", "count", count),
            Evidence("journal", "metric", "priority", priority),
            Evidence("journal", "metric", "latest_time", _when(item["latest"])),
        ),
        actions,
        (),
        True,
    )


def report(snapshot: dict, version: str = "") -> Report:
    """Judge a snapshot. It reads nothing else, not even the clock."""
    source = snapshot["sources"]["journal"]
    failure = source.get("failure") or ""
    truncated = bool(source.get("truncated"))
    rows = entries(source["stdout"], truncated)
    checks: list[Check] = []
    errors: tuple[str, ...] = ()
    code = contract.EXIT_OK
    if failure and not rows:
        state = "unsupported" if failure == "missing_program" else "failed"
        checks.append(Check(CHECK, state, failure))
        errors = ("The system journal couldn't be read.",)
        code = (
            contract.EXIT_MISSING_CAPABILITY
            if failure == "missing_program"
            else contract.EXIT_FAILED
        )
    elif not snapshot.get("log_reader"):
        checks.append(Check(CHECK, "skipped", "cannot_read_logs"))
    elif failure:
        checks.append(Check(CHECK, "failed", failure))
    else:
        checks.append(Check(CHECK, "ran"))
    clusters = cluster(rows)
    if truncated:
        checks.append(Check("sys.journal.older", "skipped", "output_truncated"))
    elif len(rows) >= MAX_ENTRIES:
        checks.append(Check("sys.journal.older", "skipped", "entry_limit"))
    if len(clusters) > MAX_CLUSTERS:
        checks.append(Check("sys.journal.rarer", "skipped", "too_many_kinds"))
    status = "ok"
    if errors:
        status = "error"
    elif any(check.status != "ran" for check in checks):
        status = "partial"
    return Report(
        "system",
        "journal",
        status,
        snapshot["host"],
        (
            {
                "id": "journal",
                "argv": source.get("argv", []),
                "exit_code": source.get("exit_code"),
                "truncated": truncated,
            },
        ),
        tuple(checks),
        tuple(_finding(item) for item in clusters[:MAX_CLUSTERS]),
        errors,
        version,
        str(snapshot.get("collected_at", "")),
        code,
    )
