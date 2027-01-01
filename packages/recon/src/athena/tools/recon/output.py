"""What every recon command shares: its options, and printing a report as text or JSON.

Section CLI files (`cli_usb.py`, `cli_connections.py` and so on) call `show`, so each prints the
same way, and none needs to edit another's file. The text is core's report layout
(`athena.core.report_view`, through `domains/recon/render.py`).
"""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena import __version__, contract
from athena.core import agent_output
from athena.core.agent_options import AgentOptions
from athena.domains.recon import render, report

console = Console()
err_console = Console(stderr=True)
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
StableOption = Annotated[
    bool, typer.Option("--stable", help="With --json, leave out what differs between runs.")
]
SaveOption = Annotated[
    Path | None, typer.Option("--save-snapshot", help="Save what was read to this file.")
]
FromOption = Annotated[
    Path | None, typer.Option("--from-snapshot", help="Use a saved snapshot, reading nothing.")
]
DetailsOption = Annotated[bool, typer.Option("--details", help="Every explanation and command.")]
BriefOption = Annotated[
    bool,
    typer.Option(
        "--brief", help="Only what needs attention. What couldn't be checked still shows."
    ),
]


def fail(message: str, as_json: bool, code: int = contract.EXIT_FAILED) -> None:
    if as_json:
        typer.echo(json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]}))
    else:
        err_console.print(Text(message, style="red"))
    raise typer.Exit(code)


def show(
    chosen: tuple[str, ...],
    command: str,
    as_json: bool = False,
    stable: bool = False,
    save_snapshot: Path | None = None,
    from_snapshot: Path | None = None,
    options: dict[str, dict] | None = None,
    details: bool | None = None,
    brief: bool = False,
    agent: AgentOptions | None = None,
) -> None:
    """Read (or load) the chosen sections, judge them, and print the report.

    `details` left as None means: in full for one section, and short for all of them, as the
    overview does. Neither it nor `brief` changes the JSON.
    """
    agent = agent or AgentOptions()
    chosen_format = agent.format(as_json)
    as_json = chosen_format == "json"
    try:
        if from_snapshot:
            raw = json.loads(from_snapshot.expanduser().read_text(encoding="utf-8"))
            snapshot = report.check_snapshot(raw)
            snapshot = {
                **snapshot,
                "sections": {
                    name: data for name, data in snapshot["sections"].items() if name in chosen
                },
            }
        else:
            snapshot = report.collect(chosen, options)
    except (OSError, ValueError) as exc:
        message = f"Couldn't read the snapshot: {exc}"
        if chosen_format == "agent":
            typer.echo(agent_output.error("recon", command, message), nl=False)
            raise typer.Exit(contract.EXIT_FAILED) from exc
        fail(message, as_json)
    if save_snapshot:
        path = save_snapshot.expanduser()
        path.touch(mode=0o600, exist_ok=True)
        path.write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    result = report.build(snapshot, command, __version__)
    if chosen_format == "agent":
        agent.emit(result)
        return
    if as_json:
        typer.echo(result.to_json(stable))
        return
    if details is None:
        details = len(chosen) == 1
    for part in render.renderables(report.judge(snapshot), details, brief):
        console.print(part)
