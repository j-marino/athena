"""`athena recon usb found` and `usb image`: a USB stick you found. Owned by phase R2.

Both are stubs until R2. They say so, and claim nothing. Athena never runs the guide's commands,
never mounts an image, and reads one only in the sandbox with userspace tools.
"""

from pathlib import Path
from typing import Annotated

import typer

from athena import __version__
from athena.contract import Check, Report
from athena.tools.recon import output

NOT_BUILT = "isn't built yet, so Athena hasn't looked at anything. This says nothing either way."


def _stub(command: str, check: str, what: str, as_json: bool, stable: bool) -> None:
    report = Report(
        "recon",
        command,
        "partial",
        {},
        checks=(Check(check, "skipped", f"{what} {NOT_BUILT}"),),
        version=__version__,
    )
    if as_json:
        typer.echo(report.to_json(stable))
    else:
        output.console.print(f"{what} {NOT_BUILT}", markup=False, highlight=False)


def register(usb_app: typer.Typer) -> None:
    @usb_app.command()
    def found(as_json: output.JsonOption = False, stable: output.StableOption = False) -> None:
        """Steps for plugging in a USB stick you found, guarded. Not built yet."""
        _stub("usb found", "recon.usb.found", "The found-USB guide", as_json, stable)

    @usb_app.command()
    def image(
        file: Annotated[Path, typer.Argument(help="An image of a stick, made with dd.")],
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
    ) -> None:
        """Read a stick's image in the sandbox, never mounted. Not built yet."""
        _stub("usb image", "recon.usb.image", "Reading a stick's image", as_json, stable)
