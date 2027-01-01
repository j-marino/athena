"""`athena recon here`: what this machine can tell about the network it's on. Sends nothing.

It reads only what this machine already knows: its routes, links, addresses, neighbour table,
listening sockets, DNS settings, firewalld's state and the Wi-Fi list from the cache. No packet
leaves, nothing is pinged or scanned, no name is resolved, and nothing is kept unless you save a
snapshot with `--save-snapshot`, which holds no device names or network names either.
"""

import typer

from athena.core.agent_options import Options, shared_options
from athena.tools.recon import output


def register(app: typer.Typer) -> None:
    @app.command("here")
    @shared_options("stable", "save_snapshot", "from_snapshot", "brief")
    def here_command(options: Options) -> None:
        """What this machine can tell about the network it's on. Sends nothing, keeps nothing."""
        output.show(("here",), "here", options)
