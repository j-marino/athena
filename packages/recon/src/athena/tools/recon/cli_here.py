"""`athena recon here`: what this machine can tell about the network it's on. Sends nothing.

With `--outside` it also walks the connection to the internet, and checks it for tampering. That
contacts a few fixed hosts, so it's off by default. A person at a terminal agrees by passing the
option, and the hosts are named before anything is sent. An agent, or a run with no terminal, must
spend the `outside` grant a person gave it, or it's refused. Nothing from `--outside` is saved.
"""

import sys
from typing import Annotated

import typer
from rich.text import Text

from athena import contract
from athena.core import board, grants
from athena.core.agent_options import Options, shared_options
from athena.domains.recon import outside
from athena.tools.recon import output

OutsideOption = Annotated[
    bool,
    typer.Option(
        "--outside",
        help="Also walk the connection to the internet and check it for tampering. Contacts a few "
        "fixed hosts, named first. Nothing is saved.",
    ),
]


def gate(as_json: bool) -> None:
    """Refuse unless a person is at a terminal, or an agent has an `outside` grant to spend."""
    if board.known_agent() or not sys.stdin.isatty():
        try:
            left = grants.spend("outside")
        except grants.GrantError as exc:
            output.fail(f"Not contacted. {exc}", as_json, contract.EXIT_USAGE)
        output.err_console.print(Text(f"A person allowed this. {left} more after it."))


def register(app: typer.Typer) -> None:
    @app.command("here")
    @shared_options("stable", "save_snapshot", "from_snapshot", "brief")
    def here_command(options: Options, outside_check: OutsideOption = False) -> None:
        """What this machine can tell about the network it's on. Sends nothing unless --outside."""
        if not outside_check:
            output.show(("here",), "here", options)
            return
        # Its answers are live, and kept nowhere, so a saved or loaded snapshot could only mislead.
        if options.save_snapshot or options.from_snapshot:
            output.fail(
                "--outside can't be saved or read from a snapshot: its answers aren't kept.",
                options.as_json,
                contract.EXIT_USAGE,
            )
        gate(options.as_json)
        output.err_console.print(Text(outside.announce(), style="dim"))
        # Imported here, so `athena recon here` without the option never loads the network code.
        from athena.tools.recon import outside_net

        output.show(("here",), "here", options, {"here": {"outside_walk": outside_net.walk}})
