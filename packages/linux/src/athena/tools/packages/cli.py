"""Command-line interface for package health."""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from athena import __version__, contract
from athena.contract import Report
from athena.core import flag_notes
from athena.core.sanitize import sanitize
from athena.domains.system import packages

EXAMPLES = """\
Examples:
athena packages               updates, security fixes and leftovers
athena packages --deep        also look for broken dependencies, which takes about a minute
athena packages --json        the same, for a script or an AI to read

It only uses what dnf has already downloaded, so nothing goes over the network, and it says how old
that is. It changes nothing. Any command it suggests is yours to run, and dnf asks before changing
anything. Only dnf is understood so far."""
app = typer.Typer(epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
_STYLES = {"high": "bold red", "medium": "bold yellow", "low": "bold", "info": ""}
_REASONS = {
    "slow_add_deep": "it's slow, so add --deep to include it",
    "missing_program": "dnf isn't on this system",
    "timeout": "it took too long",
    "failed": "dnf couldn't answer, maybe because its data hasn't been downloaded yet",
}


def _print(report: Report) -> None:
    for error in report.errors:
        console.print(Text(sanitize(error), style="yellow"))
    seen: set = set()
    for finding in report.ordered_findings():
        console.print(Text(sanitize(finding.title), style=_STYLES[finding.severity]))
        console.print(Padding(Text(sanitize(finding.detail)), (0, 0, 0, 2), expand=False))
        for action in finding.actions:
            command = " ".join(sanitize(word) for word in action.argv)
            console.print(Text(f"  {sanitize(action.title)}: {command}", "cyan"), soft_wrap=True)
            notes = flag_notes.short_line(command, seen) if flag_notes.enabled() else ""
            if notes:
                console.print(Text(f"    {notes}", "dim"))
            if action.undo:
                undo = " ".join(sanitize(word) for word in action.undo)
                console.print(Text(f"    Later, this may undo it: {undo}", "dim"), soft_wrap=True)
        console.print()
    for check in report.checks:
        if check.status != "ran":
            reason = _REASONS.get(check.reason, sanitize(check.reason))
            console.print(Text(f"? Not checked: {sanitize(check.id)} ({reason})", "yellow"))
    console.print(Text("Learn more: athena explain packages", "dim"))


@app.callback(invoke_without_command=True)
def main(
    deep: Annotated[
        bool, typer.Option("--deep", help="Also check dependencies. It takes about a minute.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    stable: Annotated[
        bool, typer.Option("--stable", help="With --json, leave out what differs between runs.")
    ] = False,
    from_snapshot: Annotated[
        Path | None, typer.Option("--from-snapshot", help="Use a saved snapshot, reading nothing.")
    ] = None,
    save_snapshot: Annotated[
        Path | None, typer.Option("--save-snapshot", help="Save what was read to this file.")
    ] = None,
) -> None:
    """See updates, leftovers and broken packages. It changes nothing."""
    try:
        if from_snapshot:
            raw = json.loads(from_snapshot.expanduser().read_text(encoding="utf-8"))
            snapshot = packages.check_snapshot(raw)
        else:
            if deep and not as_json:
                err_console.print(Text("Checking dependencies. This takes about a minute.", "dim"))
            snapshot = packages.collect(deep)
    except (OSError, ValueError, packages.BadSnapshot) as exc:
        message = f"Couldn't read the snapshot: {exc}"
        if as_json:
            print(json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]}))
        else:
            err_console.print(Text(message, style="red"))
        raise typer.Exit(contract.EXIT_FAILED) from exc
    if save_snapshot:
        save_snapshot.expanduser().write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    report = packages.report(snapshot, __version__)
    if as_json:
        print(report.to_json(stable))
    else:
        _print(report)
    raise typer.Exit(report.exit_code)
