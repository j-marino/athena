"""Command-line interface for the screen tool."""

import json
import time
from pathlib import Path
from typing import Annotated

import typer
from PIL import Image, UnidentifiedImageError
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from athena.core.disclaimer import DISCLAIMER
from athena.tools.screen.capture import CaptureError, capture_fullscreen
from athena.tools.screen.pipeline import AnalysisResult, analyze
from athena.tools.screen.snip import SnipError, select_region

EXAMPLES = """\
Examples:
athena screen snip          choose a region, then read any QR code in it
athena screen snip --ocr    and its text too
athena screen capture       the whole screen
athena screen scan qr.png   an image file you already have"""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)

OcrOption = Annotated[bool, typer.Option("--ocr", help="Also extract text with OCR.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
SaveOption = Annotated[Path | None, typer.Option(help="Also save the image as a PNG here.")]
DelayOption = Annotated[int, typer.Option(min=0, help="Seconds to wait before capturing.")]


@app.command()
def capture(
    delay: DelayOption = 0,
    as_json: JsonOption = False,
    save: SaveOption = None,
    ocr: OcrOption = False,
) -> None:
    """Capture the whole screen once and analyze it."""
    image = _capture(delay)
    _save_if_asked(image, save)
    _report(analyze(image, ocr=ocr), as_json)


@app.command()
def snip(
    delay: DelayOption = 0,
    as_json: JsonOption = False,
    save: SaveOption = None,
    ocr: OcrOption = False,
) -> None:
    """Select a region of the screen and analyze it."""
    image = _capture(delay)
    try:
        region = select_region(image)
    except SnipError as exc:
        _fail(str(exc))
    if region is None:
        err_console.print("Cancelled.", markup=False)
        raise typer.Exit(1)
    _save_if_asked(region, save)
    _report(analyze(region, ocr=ocr), as_json)


@app.command()
def scan(
    image_path: Annotated[Path, typer.Argument(metavar="IMAGE", help="Image file to analyze.")],
    as_json: JsonOption = False,
    ocr: OcrOption = False,
) -> None:
    """Analyze an existing image file."""
    try:
        with Image.open(image_path) as image:
            image.load()
    except (OSError, UnidentifiedImageError, Image.DecompressionBombError) as exc:
        _fail(f"Couldn't read {image_path}: {exc}")
    _report(analyze(image, ocr=ocr), as_json)


def _capture(delay: int) -> Image.Image:
    if delay:
        err_console.print(f"Capturing in {delay}s...", markup=False)
        time.sleep(delay)
    try:
        return capture_fullscreen(on_slow=_warn_slow_capture)
    except CaptureError as exc:
        _fail(str(exc))


def _save_if_asked(image: Image.Image, path: Path | None) -> None:
    if path is None:
        return
    try:
        image.save(path, format="PNG")
    except OSError as exc:
        _fail(f"Couldn't save {path}: {exc}")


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
    console.print(Text(DISCLAIMER, style="dim"))
