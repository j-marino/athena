"""Command-line interface for your machines on your tailnet."""

import json
import subprocess
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena import __version__, contract
from athena.core import agent_output, git_sync, parts
from athena.core import report_view as rv
from athena.core.agent_options import (
    AgentOptions,
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
)
from athena.core.sanitize import sanitize
from athena.domains.fleet import judge, projection, render
from athena.tools.fleet import live, ops

EXAMPLES = """\
Examples:
athena fleet status                         your machines, and what each last reported
athena fleet enroll server                  let Athena connect to one of them
athena fleet status --live server --user me read it now over SSH, saving nothing
athena fleet publish --remote me@server:fleet.git
                                            send this machine's numbers to your own server
athena fleet timer on                       send them about every six hours

A check-in is a few numbers, like how full the disk is. It holds no names, addresses or logs, and
only goes to a machine of yours on your tailnet. Without Tailscale, this shows solo mode."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
MachineArgument = Annotated[str, typer.Argument(help="Its id or name, from fleet status.")]
ERRORS = (ops.FleetError, git_sync.UnsafeRemote, OSError, subprocess.SubprocessError)


def _fail(command: str, problem: Exception, chosen: str = "text") -> None:
    message = str(problem)
    if chosen == "agent":
        typer.echo(agent_output.error("fleet", command, message), nl=False)
    elif chosen == "json":
        typer.echo(json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]}))
    else:
        err_console.print(Text(sanitize(message), style="red"))
    raise typer.Exit(contract.EXIT_FAILED) from problem


@app.command()
def status(
    refresh: Annotated[
        bool, typer.Option("--refresh", help="Get the newest check-ins first.")
    ] = False,
    machine: Annotated[
        str | None, typer.Option("--live", help="Read this enrolled machine now, over SSH.")
    ] = None,
    user: Annotated[
        str | None, typer.Option("--user", help="With --live, the account to sign in to there.")
    ] = None,
    details: Annotated[bool, typer.Option("--details", help="Every explanation.")] = False,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """Your machines: which are online, and how each last said it was doing."""
    options = AgentOptions(fmt, detail, max_bytes, finding)
    chosen = options.format(as_json)
    try:
        if machine:
            node, report = live.read(machine, user)
            view = parts.provider("overview_remote").view(report, node["name"])
        else:
            snapshot = ops.snapshot(refresh)
            report = judge.judge(snapshot, __version__)
            view = render.build(snapshot, report)
    except ERRORS as exc:
        _fail("status", exc, chosen)
    if chosen == "agent":
        options.emit(report)
    elif chosen == "json":
        typer.echo(report.to_json())
    else:
        for part in rv.renderables(view, details, False):
            console.print(part)


@app.command()
def enroll(machine: MachineArgument) -> None:
    """Let Athena connect to a machine. Only you add to this."""
    try:
        node = ops.enroll(machine)
    except ERRORS as exc:
        _fail("enroll", exc)
    console.print(Text(f"Enrolled {sanitize(node['name'])} ({node['id']})."))


@app.command()
def unenroll(machine: MachineArgument) -> None:
    """Stop letting Athena connect to a machine."""
    try:
        node_id = ops.unenroll(machine)
    except ERRORS as exc:
        _fail("unenroll", exc)
    console.print(Text(f"Removed {sanitize(node_id)}."))


@app.command()
def publish(
    remote: Annotated[
        str | None,
        typer.Option("--remote", help="A bare Git repository on your tailnet. Remembered."),
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Print what would be sent, and send nothing.")
    ] = False,
    as_json: JsonOption = False,
) -> None:
    """Send this machine's numbers to your own server, for your other machines to see."""
    chosen = "json" if as_json else "text"
    try:
        if dry_run:
            sent = projection.build("this-machine", 0, projection.collect(__version__))
            data = {"node_id": "", "machines": 0, "sent": sent}
        else:
            data = ops.publish(remote)
    except ERRORS as exc:
        _fail("publish", exc, chosen)
    if as_json:
        typer.echo(json.dumps(contract.data_envelope("fleet", "publish", data), indent=2))
        return
    values = [
        f"  {name}: {data['sent'][name]}" for name in projection.FIELDS if name in data["sent"]
    ]
    first = "Would send this, and nothing else:" if dry_run else "Sent this, and nothing else:"
    console.print(Text("\n".join([first, *values])))
    if not dry_run:
        console.print(Text(f"{data['machines']} machine(s) have checked in.", style="dim"))


@app.command()
def timer(
    state: Annotated[str, typer.Argument(metavar="[on|off]", help="Turn it on or off.")] = "",
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
    as_json: JsonOption = False,
) -> None:
    """Send a check-in about every six hours. Off unless you turn it on."""
    chosen = "json" if as_json else "text"
    if state not in ("", "on", "off"):
        _fail("timer", ops.FleetError("Say on or off, or nothing to see whether it's on."), chosen)
    try:
        if state == "on":
            if not yes:
                console.print(
                    Text(
                        "systemd will run 'athena fleet publish' about every six hours while "
                        "you're logged in, and it exits after each. It sends what 'athena fleet "
                        "publish --dry-run' shows, only to your own machine. Your SSH key must "
                        "work without a password being typed."
                    )
                )
                if not typer.confirm("Turn it on?"):
                    raise typer.Exit(0)
            ops.timer_on()
        elif state == "off":
            ops.timer_off()
        data = ops.timer_state()
    except ERRORS as exc:
        _fail("timer", exc, chosen)
    if as_json:
        typer.echo(json.dumps(contract.data_envelope("fleet", "timer", data), indent=2))
    else:
        console.print(f"The check-in timer is {'on' if data['enabled'] else 'off'}.")


@app.command()
def taildrop(as_json: JsonOption = False) -> None:
    """Take files sent to this machine with Taildrop, and keep text as unverified notes."""
    try:
        data = ops.taildrop()
    except ERRORS as exc:
        _fail("taildrop", exc, "json" if as_json else "text")
    if as_json:
        typer.echo(json.dumps(contract.data_envelope("fleet", "taildrop", data), indent=2))
        return
    if not data["saved"] and not data["left"]:
        console.print("No files were waiting.")
    for item in data["saved"]:
        console.print(Text(f"{item['id']}  {sanitize(item['file'])}"))
    for item in data["left"]:
        console.print(Text(f"left alone: {sanitize(item['file'])}, because {item['why']}"))
    if data["left"]:
        console.print(Text(f"They're in {data['folder']}", style="dim"))
