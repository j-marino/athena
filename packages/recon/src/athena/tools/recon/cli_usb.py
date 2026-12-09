"""`athena recon usb`: what's plugged in, and anything odd about it. Owned by phase R1."""

import typer

from athena.tools.recon import output


def register(app: typer.Typer) -> typer.Typer:
    """Add `usb` to recon, and return its group so the found-stick commands can join it."""
    usb_app = typer.Typer(invoke_without_command=True)

    @usb_app.callback()
    def usb(
        ctx: typer.Context,
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        from_snapshot: output.FromOption = None,
    ) -> None:
        """What's plugged in, and anything odd about it. Not built yet."""
        if ctx.invoked_subcommand is None:
            output.show(("hardware",), "usb", as_json, stable, None, from_snapshot)

    app.add_typer(usb_app, name="usb")
    return usb_app
