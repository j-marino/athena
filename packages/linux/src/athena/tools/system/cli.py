"""Command-line interface for the system tool."""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from athena import __version__, contract
from athena.domains.system import boot as boot_checks
from athena.tools.system.render import lines

EXAMPLES = """\
Examples:
athena system boot                     what took the time on your last boot
athena system bottlenecks              what's holding your machine back right now
athena system boot --json              the same, for a script or an AI to read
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
) -> None:
    """What took the time on your last boot, and what each stage is."""
    try:
        snapshot = _load(from_snapshot) if from_snapshot else boot_checks.collect()
    except (OSError, ValueError, boot_checks.BadSnapshot) as exc:
        message = f"Couldn't read the snapshot: {exc}"
        if as_json:
            typer.echo(
                json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]})
            )
        else:
            err_console.print(Text(message, style="red"))
        raise typer.Exit(contract.EXIT_FAILED) from exc
    if save_snapshot:
        save_snapshot.expanduser().write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    report = boot_checks.report(snapshot, __version__)
    if as_json:
        typer.echo(report.to_json(stable))
    else:
        for indent, text, style in lines(report):
            console.print(Padding(Text(text, style=style), (0, 0, 0, indent), expand=False))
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
) -> None:
    """What's holding your machine back right now, measured over a few seconds."""
    from athena.core import practice
    from athena.domains.system import bottlenecks as checks

    try:
        if from_snapshot:
            raw = json.loads(from_snapshot.expanduser().read_text(encoding="utf-8"))
            snapshot = checks.check_snapshot(raw)
        else:
            snapshot = checks.collect(window)
    except (OSError, ValueError, checks.BadSnapshot) as exc:
        message = f"Couldn't read the snapshot: {exc}"
        if as_json:
            typer.echo(
                json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]})
            )
        else:
            err_console.print(Text(message, style="red"))
        raise typer.Exit(contract.EXIT_FAILED) from exc
    if save_snapshot:
        save_snapshot.expanduser().write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    report = practice.added_to(checks.report(snapshot, __version__))
    if as_json:
        typer.echo(report.to_json(stable))
        return
    for indent, text, style in lines(report):
        console.print(Padding(Text(text, style=style), (0, 0, 0, indent), expand=False))


def _load(path: Path) -> dict:
    return boot_checks.check_snapshot(json.loads(path.expanduser().read_text(encoding="utf-8")))
