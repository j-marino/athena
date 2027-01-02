"""`athena recon map`: this machine, its network, its Bluetooth and the internet, as one tree.

By default it reads only what's already known, and sends nothing: the devices remembered from
earlier network scans, the Bluetooth devices in the owner's memory if they turned it on, and this
machine's live connections. `--scan` runs the network scan and the Bluetooth search first, and
each asks first, exactly as `athena recon network scan` and `athena recon radio
--bluetooth-scan` do. The drawing is pure, in `domains/recon/netmap.py`.

`--save FILE` writes the map as one file: `.html` opens in a browser, `.svg` is a picture. The
pictures are pure too, in `domains/recon/map_svg.py`. The file holds the home network's details,
so it's created private (0600) and never overwrites a file unless `--force` is given.
"""

import json
import os
import stat
from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text

from athena import contract
from athena.core.agent_options import JsonOption
from athena.core.sanitize import sanitize
from athena.domains.recon import map_svg, netmap, network
from athena.tools.recon import map_data, output

ScanOption = Annotated[
    bool,
    typer.Option(
        "--scan",
        help="Scan your network and search for Bluetooth devices first. Each asks first.",
    ),
]
DeepOption = Annotated[
    bool,
    typer.Option(
        "--deep", help="With --scan, also ask smart devices what they are, and try riskier ports."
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
SaveOption = Annotated[
    str | None,
    typer.Option(
        "--save",
        metavar="FILE",
        help="Write the map to FILE: .html opens in a browser, .svg is a picture. It holds "
        "your home network's details. Nothing is overwritten unless you add --force.",
    ),
]
ForceOption = Annotated[
    bool,
    typer.Option("--force", help="With --save, replace an existing file."),
]


def register(parent: typer.Typer) -> None:
    parent.command("map")(map_command)


def _say(text: str, style: str = "") -> None:
    output.err_console.print(Text(text, style=style))


def _scans(
    names: bool, yes: bool, as_json: bool, deep: bool = False
) -> tuple[dict | None, list, dict | None]:
    """The network scan and the Bluetooth search, each asked for as it is on its own.

    A refusal or a "no" for one still draws the map from what's known, and says so.
    """
    from athena.domains.recon import radio
    from athena.tools.recon import cli_network, cli_radio, lan_store

    scan, findings, found = None, [], None
    if lan_store.ranges():
        try:
            scan, findings, _checks = cli_network.run_scan(
                "", network.RATE, network.LIMIT, as_json, deep
            )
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


def save_target(save: str, force: bool, as_json: bool) -> Path:
    """Check the file before anything is scanned: its ending, its folder, and that it's free."""
    path = Path(save)
    shown = sanitize(save)
    if path.suffix.lower() not in (".html", ".svg"):
        output.fail(
            "--save needs a file name ending in .html or .svg.", as_json, contract.EXIT_USAGE
        )
    if as_json:
        output.fail(
            "--save writes a picture, so it can't be used with --json.",
            as_json,
            contract.EXIT_USAGE,
        )
    if not path.parent.is_dir():
        output.fail(f"The folder for {shown} doesn't exist.", as_json, contract.EXIT_USAGE)
    if path.is_symlink():
        output.fail(f"{shown} is a link, so it wasn't written. Give a file name instead.", as_json)
    if path.exists() and not force:
        output.fail(f"{shown} already exists. Add --force to replace it.", as_json)
    return path


def save_private(path: Path, text: str, force: bool) -> None:
    """Create the file private (0600), and never follow a link. Without --force, never replace."""
    shown = sanitize(str(path))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        if force and os.path.lexists(path):
            if path.is_symlink() or not stat.S_ISREG(path.lstat().st_mode):
                output.fail(f"{shown} isn't a plain file, so it wasn't replaced.", False)
            path.unlink()
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        output.fail(f"{shown} already exists. Add --force to replace it.", False)
    except OSError as exc:
        output.fail(f"Couldn't write {shown}: {exc.strerror or 'unknown error'}.", False)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(text)
    except OSError as exc:
        path.unlink(missing_ok=True)  # Ours: the exclusive open just made it, so no partial file.
        output.fail(f"Couldn't write {shown}: {exc.strerror or 'unknown error'}.", False)


def map_command(
    scan: ScanOption = False,
    deep: DeepOption = False,
    names: NamesOption = False,
    yes: YesOption = False,
    as_json: JsonOption = False,
    plain: AsciiOption = False,
    save: SaveOption = None,
    force: ForceOption = False,
) -> None:
    """A map of your network, your Bluetooth and the internet, in the terminal.

    It reads what's already known and sends nothing, unless you add --scan. With --save FILE it
    writes the map to a file instead: .html for a browser, .svg for a picture.
    """
    if deep and not scan:
        output.fail("--deep needs --scan.", as_json, contract.EXIT_USAGE)
    target = save_target(save, force, as_json) if save is not None else None
    network_scan, findings, radio_data = (None, [], None)
    if scan:
        network_scan, findings, radio_data = _scans(names, yes, as_json, deep)
    graph = map_data.read(
        names=names,
        network_scan=network_scan,
        network_findings=findings,
        radio_data=radio_data,
    )
    if target is not None:
        text = map_svg.html(graph) if target.suffix.lower() == ".html" else map_svg.svg(graph)
        save_private(target, text, force)
        output.console.print(
            f"Saved the map to {sanitize(save or '')}. It holds details of your home network, "
            "so think before you share it.",
            highlight=False,
        )
        return
    if as_json:
        typer.echo(json.dumps(contract.data_envelope("recon", "map", graph), indent=1))
        return
    console = output.console
    fancy = console.is_terminal and not console.no_color and not plain
    for line in netmap.lines(graph, width=max(40, console.width), unicode=fancy):
        console.print(line, soft_wrap=True, highlight=False)
