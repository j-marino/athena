"""`athena recon public`: what the internet sees of this connection. Owned by phase R5.

The lookup itself will live only in `tools/recon/public.py`, with a fixed list of hosts checked on
every request and redirect. Until then this contacts nothing.
"""

import typer

from athena.tools.recon import output


def register(app: typer.Typer) -> None:
    @app.command()
    def public(as_json: output.JsonOption = False, stable: output.StableOption = False) -> None:
        """What the internet sees of this connection. Not built yet, so it contacts nothing."""
        output.show(("public",), "public", as_json, stable)
