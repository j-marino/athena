"""Command-line interface for the steg tool."""

from typing import Annotated

import typer
from rich.console import Console

from athena.core.agent_options import Options, fail, shared_options
from athena.core.recipe_scan import RecipeScanError, collect
from athena.core.report import DetailsOption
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


@app.callback()
def main() -> None:
    """Look for hidden data in images, audio and video."""


@app.command()
@shared_options()
def analyze(
    options: Options,
    path: Annotated[str, typer.Argument(metavar="PATH", help="A media file or folder.")],
    flag_prefix: Annotated[
        str, typer.Option("--flag-prefix", help="This competition's flag prefix.")
    ] = "",
    recursive: Annotated[
        bool, typer.Option("--recursive", "-r", help="Scan inside subfolders too.")
    ] = False,
    no_recipes: Annotated[
        bool, typer.Option("--no-recipes", help="Only Athena's own checks, without the recipes.")
    ] = False,
    details: DetailsOption = False,
) -> None:
    """Read media for hidden data.

    Files are never played or run. The steg recipes run tools on them in a sandbox.
    """
    try:
        findings = collect(
            "steg", path, flag_prefix, analyze_path, recursive, with_recipes=not no_recipes
        )
    except (StegError, RecipeScanError) as exc:
        fail("steg", "analyze", f"Error: {exc}", options.chosen, 1, exc)
    options.show_findings("steg", findings, console, "No media files found.", details=details)
