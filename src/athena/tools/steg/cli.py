"""Command-line interface for the steg tool."""

import json
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core.disclaimer import DISCLAIMER
from athena.core.findings import KIND_LABELS, command_is_available
from athena.core.sanitize import sanitize
from athena.tools.steg.scan import StegError, analyze_path

app = typer.Typer(no_args_is_help=True)
console = Console()
err_console = Console(stderr=True)


@app.callback()
def main() -> None:
    """Look for hidden data in images, audio and video."""


@app.command()
def analyze(
    path: Annotated[str, typer.Argument(metavar="PATH", help="A media file or folder.")],
    flag_prefix: Annotated[
        str, typer.Option("--flag-prefix", help="This competition's flag prefix.")
    ] = "",
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
) -> None:
    """Read media for hidden data. Nothing is played, run or extracted."""
    try:
        findings = sorted(analyze_path(path, flag_prefix), key=lambda finding: finding.order)
    except StegError as exc:
        err_console.print(Text(f"Error: {exc}", style="red"))
        raise typer.Exit(1) from exc
    if as_json:
        report = [finding.to_dict() for finding in findings]
        console.file.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return
    if not findings:
        console.print("No media files found.", markup=False)
    for finding in findings:
        where = f" {finding.path}" if finding.path else ""
        label = f"[{KIND_LABELS[finding.kind]}]{where}: {sanitize(finding.title)}"
        console.print(Text(label, style="bold"))
        if finding.detail:
            console.print(Text(sanitize(finding.detail)))
        for command in finding.commands:
            missing = "" if command_is_available(command) else "  (not installed)"
            console.print(Text(f"  $ {sanitize(command)}{missing}", style="dim"))
    console.print(Text(DISCLAIMER, style="dim"))
