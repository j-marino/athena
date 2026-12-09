"""Command-line interface for recon: `athena recon` and its sections.

Each section has its own file, which adds its commands through `register`. Adding a section means
a new file and one `register` line at the bottom of this one.
"""

import typer

from athena.domains.recon.sections import DEFAULT
from athena.tools.recon import cli_connections, cli_found, cli_public, cli_radio, cli_usb, output

EXAMPLES = """\
Examples:
athena recon                  hardware, connections and radio, on one screen
athena recon usb              what's plugged in, and anything odd about it
athena recon usb found        steps for a USB stick you found
athena recon connections      what this machine talks to
athena recon radio            Wi-Fi and Bluetooth around you
athena recon public           what the internet sees of this connection
athena recon --json           the same, for a script to read

Recon only listens. It reads what this machine already knows, and never scans a network, rescans
Wi-Fi or starts Bluetooth discovery. Other people's network names and addresses are never kept.
Only `athena recon public` contacts anything, and only when you run it.

Not built yet: usb found and usb image. They say so, and claim nothing they didn't check."""
app = typer.Typer(invoke_without_command=True, epilog=EXAMPLES)


@app.callback()
def main(
    ctx: typer.Context,
    as_json: output.JsonOption = False,
    stable: output.StableOption = False,
    save_snapshot: output.SaveOption = None,
    from_snapshot: output.FromOption = None,
) -> None:
    """What's plugged in, what this machine talks to, and what's around you. It only listens."""
    if ctx.invoked_subcommand is None:
        output.show(DEFAULT, "all", as_json, stable, save_snapshot, from_snapshot)


usb_app = cli_usb.register(app)
cli_found.register(usb_app)
cli_connections.register(app)
cli_radio.register(app)
cli_public.register(app)
