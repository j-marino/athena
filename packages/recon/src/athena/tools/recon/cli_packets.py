"""`athena recon packets`: what a packet capture says about a network. Reads a file, sends nothing.

Athena doesn't record packets itself: that needs root. With no file, it prints the command for a
person to run.
"""

import json
import shlex
import time
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text

from athena import __version__, contract
from athena.contract import Report
from athena.core import report_view as rv
from athena.core.agent_options import Options, shared_options
from athena.core.sanitize import sanitize
from athena.domains.recon import asn, network, packets, render, talk_svg
from athena.tools.recon import cli_map, output

WORDS = replace(render.WORDS, subject="This capture", names=packets.CHECK_NAMES)
TIP = "Add --details for every device's addresses and contacts."


def register(app: typer.Typer) -> None:
    @app.command("packets")
    @shared_options("stable", "details", "brief")
    def packets_command(
        options: Options,
        file: Annotated[
            Path | None, typer.Argument(metavar="[FILE]", help="A .pcap or .pcapng file.")
        ] = None,
        save: Annotated[
            str | None,
            typer.Option(
                "--save",
                metavar="PICTURE",
                help="Also draw who talked to whom, as an .html page or an .svg picture.",
            ),
        ] = None,
        force: cli_map.ForceOption = False,
    ) -> None:
        """Explain a packet capture: devices, who talks to whom, passwords in the open, faults.

        It reads the file once, sends nothing and keeps nothing. Passwords are noticed and never
        shown. With no file, it prints the command that records one.
        """
        if file is None:
            output.fail(how_to_record(), options.as_json, contract.EXIT_USAGE)
        target = cli_map.save_target(save, force, options.as_json) if save is not None else None
        data = read(file, options.as_json)
        if target is not None:
            draw = talk_svg.html if target.suffix.lower() == ".html" else talk_svg.svg
            cli_map.save_private(target, draw(data), force)
            output.err_console.print(
                Text(f"Saved the picture to {sanitize(str(target))}. Think before you share it.")
            )
        findings, checks = packets.judge(data)
        bad = any(check.status != "ran" for check in checks)
        report = Report(
            "recon",
            "packets",
            "partial" if bad else "ok",
            {},
            (),
            tuple(checks),
            tuple(findings),
            (),
            __version__,
            datetime.now(UTC).isoformat(timespec="seconds"),
            contract.EXIT_OK,
            {"packets": data["packets"], "seconds": data["seconds"]},
        )
        options.show(
            report,
            partial(
                rv.renderables, view(findings, checks), options.details, options.brief, tip=TIP
            ),
            output.console,
        )


def how_to_record() -> str:
    """The command that records a minute, on the card this machine is online with."""
    local = network.local()
    card = next(iter(local.get("gateways", {})), "") or "any"
    command = f"sudo timeout 60 tcpdump -i {shlex.quote(card)} -w - > capture.pcap"
    return (
        "Name a capture file. Recording needs root, so that part is yours. This records one "
        f"minute:\n\n  {command}\n  athena recon packets capture.pcap\n\n"
        "Use your network while it runs. On Wi-Fi it sees this machine's traffic and what's sent "
        "to everyone, not other people's. The file can hold private things, so delete it after."
    )


def read(file: Path, as_json: bool) -> dict:
    """The capture added up, with the owners of far addresses from the local list."""
    from athena.tools.recon import packet_wire

    try:
        data = packet_wire.read(file, makers=network.makers)
    except packet_wire.BadCapture as exc:
        output.fail(f"Couldn't read {file.name}: {exc}.", as_json)
    except OSError as exc:
        output.fail(f"Couldn't open {file.name}: {exc.strerror or exc}.", as_json)
    if not data["packets"]:
        output.fail(f"{file.name} has no packets in it.", as_json)
    data["today"] = time.strftime("%Y-%m-%d")
    data["owners"] = owners(data)
    return json.loads(json.dumps(data))


def owners(data: dict) -> dict[str, str]:
    reader, _problem = asn.open_database()
    if reader is None:
        return {}
    found = {}
    for row in data["contacts"]:
        address = row["server"]
        if address in data["hosts"] or row["name"] or address in found:
            continue
        try:
            found[address] = asn.owner(reader, address)[1]
        except (asn.MMDBError, ValueError):
            continue
    return {address: name for address, name in found.items() if name}


def view(findings, checks) -> rv.View:
    sections = {"look": "What to look at", "devices": "Devices", "capture": "The capture"}
    place = {"recon.packets.device": "devices", "recon.packets.more_devices": "devices",
             "recon.packets.summary": "capture", "recon.packets.delays": "capture"}  # fmt: skip
    pairs = [
        ("look" if f.severity in ("high", "medium", "low") else place.get(f.rule, "look"), f)
        for f in findings
    ]
    used = {name for name, _f in pairs} | {"capture"}
    shown = {name: title for name, title in sections.items() if name in used}
    return rv.build(shown, pairs, [("capture", c) for c in checks], WORDS)
