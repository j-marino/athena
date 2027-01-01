"""Choosing the output format, printing `athena.agent/1`, and counting what it saved.

What it saved is only ever claimed against what the system's own programs printed, which is what an
agent would have read without Athena. Answers with no such source are counted, not compared.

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
# Agent output is ids, paths and numbers, which take more tokens than prose. Each AI counts its own
# way, so an estimate is always a range: fewest tokens at the first, most at the second.
BYTES_PER_TOKEN = (4.0, 2.8)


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
        len(text.encode()),
        probe.bytes_read(),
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
    log_agent_event(f"{tool} {command}", flags, len(text.encode()), probe.bytes_read())
    return text


def emit_json(
    tool: str, command: str, printed: str, *, detail: str = "normal", flags: Sequence[str] = ()
) -> str:
    """What a command printed for --json, as agent lines. This is how commands that only list
    things get this format, with nothing to write for each one."""
    try:
        data = json.loads(printed)
    except ValueError:
        data = [line for line in printed.splitlines() if line.strip()]
    if isinstance(data, dict):
        if data.get("status") == "error":
            return error(tool, command, "; ".join(map(str, data.get("errors") or ["it failed"])))
        if isinstance(data.get("findings"), list):
            return emit_findings(tool, command, data["findings"], detail=detail, flags=flags)
        if "schema" in data and "data" in data:
            data = data["data"]
        if isinstance(data, dict) and "answer" in data:  # Said already, so not the report too.
            data = {key: value for key, value in data.items() if key != "report"}
    text = agent.format_data(tool, command, data, detail=detail)
    log_agent_event(f"{tool} {command}".strip(), flags, len(text.encode()), probe.bytes_read())
    return text


def error(tool: str, command: str, message: str) -> str:
    line = agent.agent_clean(message, 300).replace("\n", " ")
    return f"{agent.FORMAT} {tool} {command} status=error\nerror: {line}\n"


def log_agent_event(
    subcommand: str,
    flags: Iterable[str],
    emitted_bytes: int,
    source_bytes: int = 0,
    dead_end_hits: int = 0,
) -> None:
    """Add one line to a private log. A log that can't be written never stops Athena.

    `source_bytes` is what system programs printed for this answer, or 0 if none ran.
    $ATHENA_NO_STATS stops it, as the benchmark does to keep its own runs out of your figures.
    """
    if os.environ.get("ATHENA_NO_STATS"):
        return
    event = {
        "ts": int(time.time()),
        "subcommand": subcommand,
        # Names only, whatever was passed.
        "flags": sorted({flag.split("=", 1)[0] for flag in flags if flag.startswith("-")}),
        "agent": board.known_agent(),
        "emitted_bytes": emitted_bytes,
        "source_bytes": source_bytes,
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


def short(number: float) -> str:
    for size, unit in ((1_000_000, "M"), (1_000, "k")):
        if abs(number) >= size:
            return f"{number / size:.1f}{unit}"
    return str(round(number))


def token_range(size: int) -> str:
    """Roughly how many tokens some text is, as the fewest and the most it's likely to be."""
    low, high = (short(size / each) for each in BYTES_PER_TOKEN)
    return low if low == high else f"{low} to {high}"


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
                    "emitted_bytes": int(event["emitted_bytes"]),
                    # Older lines only compared with Athena's own JSON, so they have no source.
                    "source_bytes": int(event.get("source_bytes", 0)),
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
    """Totals, and the same for each command and each agent.

    `compared_runs` and `compared_bytes` are only the answers that had something to compare with.
    """
    counted = ("emitted_bytes", "source_bytes", "dead_end_hits")
    total = dict.fromkeys(("runs", *counted, "compared_runs", "compared_bytes"), 0)
    groups: dict[str, dict[str, dict]] = {"commands": {}, "agents": {}}
    for event in agent_events() if events is None else events:
        rows = [total]
        for group, key in (("commands", "subcommand"), ("agents", "agent")):
            rows.append(groups[group].setdefault(event[key], dict.fromkeys(total, 0)))
        for row in rows:
            row["runs"] += 1
            for key in counted:
                row[key] += event[key]
            if event["source_bytes"]:
                row["compared_runs"] += 1
                row["compared_bytes"] += event["emitted_bytes"]
    saved = total["source_bytes"] - total["compared_bytes"]
    ordered = {name: dict(sorted(rows.items())) for name, rows in groups.items()}
    return {**total, "saved_bytes": saved, **ordered}
