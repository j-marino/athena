"""Choosing the output format, printing `athena.agent/1`, and counting what it saved.

The log holds only which command ran and for which agent, which option names were given and how
many bytes went out: never values, paths, names or anything that was read.
"""

import json
import os
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence

from athena.contract import Report, agent
from athena.core import board, parts, settings
from athena.safety import probe

FORMATS = ("text", "json", "agent")
MAX_LOG_BYTES = 1024 * 1024
LOG_NAME = "agent-events.jsonl"


def resolve_format(fmt: str | None, as_json: bool = False) -> str:
    """--format wins over --json, which wins over $ATHENA_FORMAT. Text if none says."""
    if fmt:
        if fmt not in FORMATS:
            raise ValueError(f"--format must be one of {', '.join(FORMATS)}.")
        return fmt
    if as_json:
        return "json"
    chosen = os.environ.get("ATHENA_FORMAT", "")
    return chosen if chosen in FORMATS else "text"


def dead_ends(report: Report) -> list[Mapping]:
    """Known approaches that don't work here, from whichever part keeps them."""
    try:
        provider = parts.provider("dead_end_hints")
        return list(provider.dead_end_hints(report)) if provider else []
    # A hint is a bonus. A broken provider never stops the report.
    except Exception:
        return []


def emit_report(
    report: Report,
    *,
    fmt: str,
    detail: str = "normal",
    max_bytes: int | None = None,
    finding_id: str | None = None,
    command_name: str = "",
    flags: Sequence[str] = (),
) -> str:
    """The report as JSON or agent lines. Only agent output is logged."""
    if fmt == "json":
        return report.to_json() + "\n"
    hints = dead_ends(report)
    text = agent.format_report(
        report,
        detail=detail,
        max_bytes=max_bytes,
        finding_id=finding_id,
        safe_commands=probe.ALLOWED,
        dead_ends=hints,
    )
    log_agent_event(
        command_name or f"{report.tool} {report.command}",
        flags,
        len(report.to_json().encode()),
        len(text.encode()),
        len(hints),
    )
    return text


def emit_findings(
    tool: str,
    command: str,
    findings: Sequence[Mapping],
    *,
    detail: str = "normal",
    max_bytes: int | None = None,
    finding_id: str | None = None,
    flags: Sequence[str] = (),
) -> str:
    """The same for file analysis findings."""
    text = agent.format_findings_legacy(
        tool, command, findings, detail=detail, max_bytes=max_bytes, finding_id=finding_id
    )
    raw = json.dumps(list(findings), ensure_ascii=False, indent=2)
    log_agent_event(f"{tool} {command}", flags, len(raw.encode()), len(text.encode()))
    return text


def error(tool: str, command: str, message: str) -> str:
    line = agent.agent_clean(message, 300).replace("\n", " ")
    return f"{agent.FORMAT} {tool} {command} status=error\nerror: {line}\n"


def log_agent_event(
    subcommand: str,
    flags: Iterable[str],
    raw_bytes: int,
    emitted_bytes: int,
    dead_end_hits: int = 0,
) -> None:
    """Add one line to a private log. A log that can't be written never stops Athena."""
    event = {
        "ts": int(time.time()),
        "subcommand": subcommand,
        # Names only, whatever was passed.
        "flags": sorted({flag.split("=", 1)[0] for flag in flags if flag.startswith("-")}),
        "agent": board.known_agent(),
        "raw_bytes": raw_bytes,
        "emitted_bytes": emitted_bytes,
        "dead_end_hits": dead_end_hits,
    }
    folder = settings.state_dir()
    file = folder / LOG_NAME
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if file.exists() and file.stat().st_size >= MAX_LOG_BYTES:
            os.replace(file, file.with_name(LOG_NAME + ".1"))
        flags_open = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        handle = os.open(file, flags_open, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as output:
            output.write(json.dumps(event) + "\n")
    except OSError:
        pass


def tokens(size: int) -> int:
    """Roughly how many tokens some text is. Each AI counts its own way; 4 bytes is a fair guess."""
    return round(size / 4)


def agent_events() -> Iterator[dict]:
    """Every usable line of the log and the one before it, oldest first."""
    folder = settings.state_dir()
    for name in (LOG_NAME + ".1", LOG_NAME):
        try:
            lines = (folder / name).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                event = json.loads(line)
                yield {
                    "ts": int(event.get("ts", 0)),
                    "subcommand": str(event["subcommand"]),
                    "agent": str(event.get("agent") or "unknown")[:20],
                    "raw_bytes": int(event["raw_bytes"]),
                    "emitted_bytes": int(event["emitted_bytes"]),
                    "dead_end_hits": int(event.get("dead_end_hits", 0)),
                }
            except (ValueError, KeyError, TypeError, AttributeError):
                continue


def log_mark() -> str:
    """Something that changes whenever the log does, so a page can tell without reading it."""
    try:
        info = (settings.state_dir() / LOG_NAME).stat()
    except OSError:
        return ""
    return f"{info.st_ino}:{info.st_mtime_ns}"


def summarize_agent_events(events: Iterable[Mapping] | None = None) -> dict:
    """Totals, and the same for each command and each agent."""
    counted = ("raw_bytes", "emitted_bytes", "dead_end_hits")
    total = dict.fromkeys(("runs", *counted), 0)
    groups: dict[str, dict[str, dict]] = {"commands": {}, "agents": {}}
    for event in agent_events() if events is None else events:
        rows = [total]
        for group, key in (("commands", "subcommand"), ("agents", "agent")):
            rows.append(groups[group].setdefault(event[key], dict.fromkeys(total, 0)))
        for row in rows:
            row["runs"] += 1
            for key in counted:
                row[key] += event[key]
    saved = total["raw_bytes"] - total["emitted_bytes"]
    ordered = {name: dict(sorted(rows.items())) for name, rows in groups.items()}
    return {**total, "saved_bytes": saved, **ordered}
