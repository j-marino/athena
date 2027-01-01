"""`athena recon public`: what the internet sees of this connection.

It contacts stat.ripe.net, so it asks first every time, naming the host (decision 54). `--yes`
skips the question for that one run only: there's no setting that turns it on for good. With no
terminal to ask on and no `--yes`, it refuses. There's no `--save-snapshot` here, because the
public address is shown and dropped, never kept.
"""

import sys
from typing import Annotated

import typer
from rich.text import Text

from athena import contract
from athena.core.agent_options import (
    AgentOptions,
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
)
from athena.domains.recon.public import COMMERCIAL, HOST
from athena.tools.recon import output

WHAT = (
    f"This asks {HOST} (RIPEstat, run by the RIPE NCC) which address your connection comes from, "
    "and who owns it, over IPv4 and IPv6. Each request holds only your address and its network. "
    "Your DNS server is also asked for the address's name. Athena keeps none of it. "
    f"{COMMERCIAL}"
)
NO_TERMINAL = (
    f"Not looked up: this contacts {HOST}, so Athena asks first, and there's no terminal to ask "
    "on. Run it in a terminal, or add --yes to agree for this one run."
)
YesOption = Annotated[
    bool,
    typer.Option(
        "--yes",
        "-y",
        help=f"Don't ask first, for this run only. It still contacts {HOST}.",
    ),
]


def terminal() -> bool:
    return sys.stdin.isatty()


def agreed(yes: bool, as_json: bool) -> bool:
    """True once a person said yes for this run. Refuses when there's no one to ask."""
    if yes:
        return True
    if not terminal():
        output.fail(NO_TERMINAL, as_json, contract.EXIT_USAGE)
    output.err_console.print(Text(WHAT))
    return typer.confirm(f"Ask {HOST} now?", default=False, err=True)


def register(app: typer.Typer) -> None:
    @app.command()
    def public(
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        yes: YesOption = False,
        brief: output.BriefOption = False,
        fmt: FormatOption = None,
        detail: DetailOption = Detail.normal,
        max_bytes: MaxBytesOption = None,
        finding: FindingOption = None,
    ) -> None:
        """What the internet sees of this connection. Asks stat.ripe.net, after you say yes."""
        if not agreed(yes, as_json):
            output.fail("Nothing was sent.", as_json)
        # Imported here, so the other recon commands never load the network code at all.
        from athena.tools.recon import public as lookup

        output.err_console.print(Text(f"Asking {HOST}...", style="dim"))
        fetched = lookup.lookup()
        options = {"public": {"fetched": fetched}}
        output.show(
            ("public",),
            "public",
            as_json,
            stable,
            options=options,
            brief=brief,
            agent=AgentOptions(fmt, detail, max_bytes, finding),
        )
