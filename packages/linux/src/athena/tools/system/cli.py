"""Command-line interface for the system tool."""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena import __version__, contract
from athena.core import agent_output
from athena.core.agent_options import (
    AgentOptions,
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
)
from athena.domains.system import boot as boot_checks
from athena.tools.system.render import renderables

EXAMPLES = """\
Examples:
athena system boot                     what took the time on your last boot
athena system bottlenecks              what's holding your machine back right now
athena system journal                  this boot's warnings and errors, grouped
athena system boot --json              the same, for a script or an AI to read
athena system boot --format agent      short lines for an AI agent
athena system boot --save-snapshot f   keep what was read, to compare or share
athena system boot --from-snapshot f   the answer from a saved snapshot

These only read. Athena changes nothing, and any command it suggests is yours to run."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)


@app.callback()
def main() -> None:
    """See how this Linux machine is doing, and learn why. It changes nothing."""


@app.command()
def boot(
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    stable: Annotated[
        bool, typer.Option("--stable", help="With --json, leave out what differs between runs.")
    ] = False,
    save_snapshot: Annotated[
        Path | None, typer.Option("--save-snapshot", help="Save what was read to this file.")
    ] = None,
    from_snapshot: Annotated[
        Path | None, typer.Option("--from-snapshot", help="Use a saved snapshot, reading nothing.")
    ] = None,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """What took the time on your last boot, and what each stage is."""
    options = AgentOptions(fmt, detail, max_bytes, finding)
    chosen = options.format(as_json)
    try:
        snapshot = _load(from_snapshot) if from_snapshot else boot_checks.collect()
    except (OSError, ValueError, boot_checks.BadSnapshot) as exc:
        _fail("boot", f"Couldn't read the snapshot: {exc}", chosen, exc)
    if save_snapshot:
        save_snapshot.expanduser().write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    report = boot_checks.report(snapshot, __version__)
    if chosen == "agent":
        options.emit(report)
    elif chosen == "json":
        typer.echo(report.to_json(stable))
    else:
        for part in renderables(report):
            console.print(part)
    raise typer.Exit(report.exit_code)


@app.command()
def bottlenecks(
    window: Annotated[float, typer.Option("--window", help="Seconds to measure, 1 to 30.")] = 3.0,
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    stable: Annotated[
        bool, typer.Option("--stable", help="With --json, leave out what differs between runs.")
    ] = False,
    save_snapshot: Annotated[
        Path | None, typer.Option("--save-snapshot", help="Save what was read to this file.")
    ] = None,
    from_snapshot: Annotated[
        Path | None, typer.Option("--from-snapshot", help="Use a saved snapshot, reading nothing.")
    ] = None,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """What's holding your machine back right now, measured over a few seconds."""
    from athena.core import practice
    from athena.domains.system import bottlenecks as checks

    options = AgentOptions(fmt, detail, max_bytes, finding)
    chosen = options.format(as_json)
    try:
        if from_snapshot:
            raw = json.loads(from_snapshot.expanduser().read_text(encoding="utf-8"))
            snapshot = checks.check_snapshot(raw)
        else:
            snapshot = checks.collect(window)
    except (OSError, ValueError, checks.BadSnapshot) as exc:
        _fail("bottlenecks", f"Couldn't read the snapshot: {exc}", chosen, exc)
    if save_snapshot:
        save_snapshot.expanduser().write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    report = practice.added_to(checks.report(snapshot, __version__))
    if chosen == "agent":
        options.emit(report)
        return
    if chosen == "json":
        typer.echo(report.to_json(stable))
        return
    for part in renderables(report):
        console.print(part)


@app.command()
def journal(
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    stable: Annotated[
        bool, typer.Option("--stable", help="With --json, leave out what differs between runs.")
    ] = False,
    save_snapshot: Annotated[
        Path | None, typer.Option("--save-snapshot", help="Save what was read to this file.")
    ] = None,
    from_snapshot: Annotated[
        Path | None, typer.Option("--from-snapshot", help="Use a saved snapshot, reading nothing.")
    ] = None,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """This boot's warnings and errors, with repeats grouped and counted."""
    from athena.domains.system import journal as checks

    options = AgentOptions(fmt, detail, max_bytes, finding)
    chosen = options.format(as_json)
    try:
        if from_snapshot:
            raw = json.loads(from_snapshot.expanduser().read_text(encoding="utf-8"))
            snapshot = checks.check_snapshot(raw)
        else:
            snapshot = checks.collect()
    except (OSError, ValueError, checks.BadSnapshot) as exc:
        _fail("journal", f"Couldn't read the snapshot: {exc}", chosen, exc)
    if save_snapshot:
        # Log lines can hold private things, so only you can read the file.
        path = save_snapshot.expanduser()
        path.touch(mode=0o600, exist_ok=True)
        path.write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    report = checks.report(snapshot, __version__)
    if chosen == "agent":
        options.emit(report)
    elif chosen == "json":
        typer.echo(report.to_json(stable))
    else:
        for part in renderables(report):
            console.print(part)
    raise typer.Exit(report.exit_code)


def _fail(command: str, message: str, chosen: str, cause: Exception) -> None:
    if chosen == "agent":
        typer.echo(agent_output.error("system", command, message), nl=False)
    elif chosen == "json":
        typer.echo(json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]}))
    else:
        err_console.print(Text(message, style="red"))
    raise typer.Exit(contract.EXIT_FAILED) from cause


def _load(path: Path) -> dict:
    return boot_checks.check_snapshot(json.loads(path.expanduser().read_text(encoding="utf-8")))
