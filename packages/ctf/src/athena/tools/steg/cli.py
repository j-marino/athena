"""Command-line interface for the steg tool."""

from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core import agent_output
from athena.core.agent_options import (
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
    flags,
)
from athena.core.recipe_scan import RecipeScanError, collect
from athena.core.report import DetailsOption, contract_finding, print_findings, print_json
from athena.tools.steg.scan import StegError, analyze_path

EXAMPLES = """\
Examples:
athena steg analyze photo.jpg       metadata, hidden data, steghide with likely passwords
athena steg analyze song.wav        tags, samples' lowest bits, and a spectrogram image
athena steg analyze ~/ctf/stego -r  every media file in a folder and its subfolders

Images it makes, like bit planes and spectrograms, are saved under
~/.local/share/athena/artifacts/ and listed with each finding."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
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
    recursive: Annotated[
        bool, typer.Option("--recursive", "-r", help="Scan inside subfolders too.")
    ] = False,
    no_recipes: Annotated[
        bool, typer.Option("--no-recipes", help="Only Athena's own checks, without the recipes.")
    ] = False,
    details: DetailsOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """Read media for hidden data.

    Files are never played or run. The steg recipes run tools on them in a sandbox.
    """
    chosen = agent_output.resolve_format(fmt, as_json)
    try:
        findings = collect(
            "steg", path, flag_prefix, analyze_path, recursive, with_recipes=not no_recipes
        )
    except (StegError, RecipeScanError) as exc:
        if chosen == "agent":
            typer.echo(agent_output.error("steg", "analyze", str(exc)), nl=False)
            raise typer.Exit(1) from exc
        err_console.print(Text(f"Error: {exc}", style="red"))
        raise typer.Exit(1) from exc
    if chosen == "agent":
        text = agent_output.emit_findings(
            "steg",
            "analyze",
            [contract_finding(item, "steg") for item in findings],
            detail=str(detail),
            max_bytes=max_bytes,
            finding_id=finding,
            flags=flags(),
        )
        typer.echo(text, nl=False)
        return
    if chosen == "json":
        print_json(console, findings, "steg", "analyze")
        return
    print_findings(console, findings, "No media files found.", details=details)
