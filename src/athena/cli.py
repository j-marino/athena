"""Command-line entry point."""

import json
import time
from pathlib import Path
from typing import Annotated

import typer
from PIL import Image, UnidentifiedImageError
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from athena.capture import CaptureError, capture_fullscreen
from athena.pipeline import AnalysisResult, analyze

app = typer.Typer(add_completion=False, help="Capture the screen and extract QR codes and text.")
console = Console()
err_console = Console(stderr=True)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    delay: Annotated[
        int, typer.Option(min=0, help="Seconds to count down before a TUI capture.")
    ] = 3,
) -> None:
    """Open the TUI when no command is given."""
    if ctx.invoked_subcommand is None:
        from athena.tui.app import AthenaApp

        AthenaApp(delay=delay).run()


@app.command()
def capture(
    delay: Annotated[int, typer.Option(min=0, help="Seconds to wait before capturing.")] = 0,
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    save: Annotated[Path | None, typer.Option(help="Also save the capture as a PNG here.")] = None,
    no_ocr: Annotated[bool, typer.Option("--no-ocr", help="Only look for a QR code.")] = False,
) -> None:
    """Capture the whole screen once and analyze it."""
    if delay:
        err_console.print(f"Capturing in {delay}s...", markup=False)
        time.sleep(delay)
    try:
        image = capture_fullscreen(on_slow=_warn_slow_capture)
        if save is not None:
            image.save(save, format="PNG")
    except (CaptureError, OSError) as exc:
        _fail(str(exc))
    _report(analyze(image, ocr=not no_ocr), as_json)


@app.command()
def scan(
    image_path: Annotated[Path, typer.Argument(metavar="IMAGE", help="Image file to analyze.")],
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
) -> None:
    """Analyze an existing image file."""
    try:
        with Image.open(image_path) as image:
            image.load()
    except (OSError, UnidentifiedImageError, Image.DecompressionBombError) as exc:
        _fail(f"Couldn't read {image_path}: {exc}")
    _report(analyze(image), as_json)


def _warn_slow_capture() -> None:
    err_console.print(
        "Waiting for the screenshot portal. Check for a KDE permission prompt.", markup=False
    )


def _fail(message: str) -> None:
    err_console.print(Text(f"Error: {message}", style="red"))
    raise typer.Exit(1)


def _report(result: AnalysisResult, as_json: bool) -> None:
    if as_json:
        console.file.write(json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n")
    else:
        _print_result(result)
    if result.failed:
        raise typer.Exit(1)


def _print_result(result: AnalysisResult) -> None:
    if result.qr_error:
        qr_body, qr_title = Text(result.qr_error, style="red"), "QR code"
    elif result.qr:
        qr_body, qr_title = Text(result.qr.text), f"QR code ({result.qr.kind})"
    else:
        qr_body, qr_title = Text("No QR code found.", style="dim"), "QR code"
    console.print(Panel(qr_body, title=qr_title))

    if result.ocr_error:
        console.print(Panel(Text(result.ocr_error, style="red"), title="Text"))
    elif result.text is not None:
        body = Text(result.text) if result.text else Text("No text found.", style="dim")
        console.print(Panel(body, title="Text"))
