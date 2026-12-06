"""Command-line interface for the CTF tool."""

import json
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core.sanitize import sanitize
from athena.tools.ctf.findings import KIND_LABELS, Finding, command_is_available
from athena.tools.ctf.scan import ScanError, analyze_path

app = typer.Typer(no_args_is_help=True)
console = Console()
err_console = Console(stderr=True)
PathArgument = Annotated[str, typer.Argument(metavar="PATH", help="A challenge file or folder.")]
PrefixOption = Annotated[
    str, typer.Option("--flag-prefix", help="This competition's flag prefix, like MYCTF.")
]


@app.command()
def analyze(
    path: PathArgument,
    flag_prefix: PrefixOption = "",
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
) -> None:
    """Read challenge files for flags, clues and what to try next. Nothing is run or extracted."""
    try:
        findings = sorted(analyze_path(path, flag_prefix), key=lambda finding: finding.order)
    except ScanError as exc:
        err_console.print(Text(f"Error: {exc}", style="red"))
        raise typer.Exit(1) from exc
    if as_json:
        console.file.write(
            json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2) + "\n"
        )
        return
    if not findings:
        console.print("Nothing stood out.", markup=False)
    for finding in findings:
        _print(finding)


def _print(finding: Finding) -> None:
    where = f" {finding.path}" if finding.path else ""
    console.print(
        Text(f"[{KIND_LABELS[finding.kind]}]{where}: {sanitize(finding.title)}", style="bold")
    )
    if finding.detail:
        console.print(Text(sanitize(finding.detail)))
    for command in finding.commands:
        missing = "" if command_is_available(command) else "  (not installed)"
        console.print(Text(f"  $ {sanitize(command)}{missing}", style="dim"))


@app.command("open")
def open_in_tui(path: PathArgument) -> None:
    """Open the TUI in CTF mode: analyse this path, with the assistant on."""
    from athena.tui.app import AthenaApp

    AthenaApp(assist=True, start=("ctf", "analyze", path)).run()
