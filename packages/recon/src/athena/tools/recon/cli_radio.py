"""`athena recon radio`: Wi-Fi and Bluetooth around you. Owned by phase R4."""

import typer

from athena.tools.recon import output


def register(app: typer.Typer) -> None:
    @app.command()
    def radio(
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        save_snapshot: output.SaveOption = None,
        from_snapshot: output.FromOption = None,
    ) -> None:
        """Wi-Fi and Bluetooth around you, from what this machine already heard. Not built yet."""
        output.show(("radio",), "radio", as_json, stable, save_snapshot, from_snapshot)
