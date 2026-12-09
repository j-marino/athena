"""`athena recon connections`: what this machine talks to. Owned by phase R3."""

import typer

from athena.tools.recon import output


def register(app: typer.Typer) -> None:
    @app.command()
    def connections(
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        save_snapshot: output.SaveOption = None,
        from_snapshot: output.FromOption = None,
    ) -> None:
        """What this machine talks to, grouped by program. Not built yet."""
        output.show(("connections",), "connections", as_json, stable, save_snapshot, from_snapshot)
