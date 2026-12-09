"""`athena recon radio`: Wi-Fi and Bluetooth around you, from what this machine already heard."""

from typing import Annotated

import typer

from athena.tools.recon import output

NamesOption = Annotated[
    bool,
    typer.Option(
        "--names",
        help="Also show nearby network and device names, this once. They're never kept.",
    ),
]


def register(app: typer.Typer) -> None:
    @app.command()
    def radio(
        names: NamesOption = False,
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        save_snapshot: output.SaveOption = None,
        from_snapshot: output.FromOption = None,
    ) -> None:
        """Wi-Fi and Bluetooth around you, from what this machine already heard.

        It never asks for a new scan and never searches for Bluetooth devices, since both
        transmit. Names of other people's networks and devices are left out unless you pass
        --names, and they're never kept.
        """
        if names and save_snapshot:
            # A snapshot is a file, and other people's names are never written down (decision 58).
            output.fail(
                "--names can't be saved. Other people's network names are shown, never kept. "
                "Save the snapshot without --names.",
                as_json,
                2,
            )
        options = {"radio": {"names": True}} if names else None
        output.show(("radio",), "radio", as_json, stable, save_snapshot, from_snapshot, options)
