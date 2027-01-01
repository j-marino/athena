"""`athena recon map`: this machine, its network, its Bluetooth and the internet, as one tree.

By default it reads only what's already known, and sends nothing: the devices remembered from
earlier network scans, the Bluetooth devices in the owner's memory if they turned it on, and this
machine's live connections. `--scan` runs the network scan and the Bluetooth search first, and
each asks first, exactly as `athena recon network scan` and `athena recon radio
--bluetooth-scan` do. The drawing is pure, in `domains/recon/netmap.py`.
"""

import json
from typing import Annotated

import typer
from rich.text import Text

from athena import contract
from athena.core.agent_options import JsonOption
from athena.domains.recon import netmap, network
from athena.tools.recon import map_data, output

ScanOption = Annotated[
    bool,
    typer.Option(
        "--scan",
        help="Scan your network and search for Bluetooth devices first. Each asks first.",
    ),
]
NamesOption = Annotated[
    bool,
    typer.Option(
        "--names",
        help="Show the names devices gave. Your own labels always show. Nothing new is kept.",
    ),
]
YesOption = Annotated[
    bool,
    typer.Option(
        "--yes",
        "-y",
        help="With --scan, search for Bluetooth without asking. A network scan always asks.",
    ),
]
AsciiOption = Annotated[
    bool,
    typer.Option("--ascii", help="Draw with plain ASCII, as when the output is piped."),
]


def register(parent: typer.Typer) -> None:
    parent.command("map")(map_command)


def _say(text: str, style: str = "") -> None:
    output.err_console.print(Text(text, style=style))


def _scans(names: bool, yes: bool, as_json: bool) -> tuple[dict | None, list, dict | None]:
    """The network scan and the Bluetooth search, each asked for as it is on its own.

    A refusal or a "no" for one still draws the map from what's known, and says so.
    """
    from athena.domains.recon import radio
    from athena.tools.recon import cli_network, cli_radio, lan_store

    scan, findings, found = None, [], None
    if lan_store.ranges():
        try:
            scan, findings, _checks = cli_network.run_scan("", network.RATE, network.LIMIT, as_json)
        except typer.Exit as exc:
            if exc.exit_code == 130:
                raise
            _say("The network wasn't scanned, so the map shows what's remembered.", "yellow")
    else:
        _say("Your network scope is empty, so the network wasn't scanned.", "yellow")
    try:
        found = cli_radio.bluetooth_scan(20, names, yes, as_json)
    except typer.Exit as exc:
        if exc.exit_code == 130:
            raise
        _say("There was no Bluetooth search, so the map shows what's remembered.", "yellow")
    radio_data = radio.collect(names=names, scan=found) if found is not None else None
    return scan, findings, radio_data


def map_command(
    scan: ScanOption = False,
    names: NamesOption = False,
    yes: YesOption = False,
    as_json: JsonOption = False,
    plain: AsciiOption = False,
) -> None:
    """A map of your network, your Bluetooth and the internet, in the terminal.

    It reads what's already known and sends nothing, unless you add --scan.
    """
    network_scan, findings, radio_data = (None, [], None)
    if scan:
        network_scan, findings, radio_data = _scans(names, yes, as_json)
    graph = map_data.read(
        names=names,
        network_scan=network_scan,
        network_findings=findings,
        radio_data=radio_data,
    )
    if as_json:
        typer.echo(json.dumps(contract.data_envelope("recon", "map", graph), indent=1))
        return
    console = output.console
    fancy = console.is_terminal and not console.no_color and not plain
    for line in netmap.lines(graph, width=max(40, console.width), unicode=fancy):
        console.print(line, soft_wrap=True, highlight=False)
