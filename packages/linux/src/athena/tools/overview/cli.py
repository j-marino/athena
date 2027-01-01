"""Command-line interface for the overview."""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena import __version__, contract
from athena.core import agent_output, practice
from athena.core.agent_options import (
    AgentOptions,
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
)
from athena.core.sanitize import sanitize
from athena.domains.system.overview import collect, rules
from athena.domains.system.overview.render import renderables

EXAMPLES = """\
Examples:
athena overview                     the whole machine, on one screen
athena overview ssh                 who can log in over SSH
athena overview network             the network you're on, and reasons to be careful
athena overview activity            has anyone tried something against this machine
athena overview watch               warn about new attempts while it runs
athena overview --details           every explanation and command
athena overview --brief             only what needs attention, or couldn't be checked
athena overview --json              the same, for a script or an AI to read
athena overview trust add NAME      say you trust a Wi-Fi network

It only reads, and asks for nothing. Any command it suggests is yours to run. It sends nothing over
the network, and never scans it. Some things need root: run sudo "$(which athena)" collect once."""
app = typer.Typer(invoke_without_command=True, epilog=EXAMPLES)
trust_app = typer.Typer(no_args_is_help=True)
app.add_typer(trust_app, name="trust", help="The Wi-Fi networks you trust. Only you add to this.")
console = Console()
err_console = Console(stderr=True)
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
StableOption = Annotated[
    bool, typer.Option("--stable", help="With --json, leave out what differs between runs.")
]
DetailsOption = Annotated[bool, typer.Option("--details", help="Every explanation and command.")]
BriefOption = Annotated[
    bool,
    typer.Option(
        "--brief", help="Only what needs attention. What couldn't be checked still shows."
    ),
]
SaveOption = Annotated[
    Path | None, typer.Option("--save-snapshot", help="Save what was read to this file.")
]
FromOption = Annotated[
    Path | None, typer.Option("--from-snapshot", help="Use a saved snapshot, reading nothing.")
]


def _show(
    sections, as_json, stable, details, save_snapshot, from_snapshot, brief=False, options=None
) -> None:
    options = options or AgentOptions()
    chosen = options.format(as_json)
    as_json = chosen == "json"
    try:
        if from_snapshot:
            raw = json.loads(from_snapshot.expanduser().read_text(encoding="utf-8"))
            snapshot = collect.check_snapshot(raw)
        else:
            snapshot = collect.collect()
    except (OSError, ValueError, collect.BadSnapshot) as exc:
        message = f"Couldn't read the snapshot: {exc}"
        if chosen == "agent":
            typer.echo(agent_output.error("overview", "read", message), nl=False)
        elif as_json:
            typer.echo(
                json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]})
            )
        else:
            err_console.print(Text(message, style="red"))
        raise typer.Exit(contract.EXIT_FAILED) from exc
    if save_snapshot:
        path = save_snapshot.expanduser()
        path.touch(mode=0o600, exist_ok=True)
        path.write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    report = practice.added_to(rules.report(snapshot, sections, __version__))
    if chosen == "agent":
        options.emit(report)
        return
    if as_json:
        typer.echo(report.to_json(stable))
        return
    for part in renderables(report, details, brief):
        console.print(part)


@app.callback()
def main(
    ctx: typer.Context,
    as_json: JsonOption = False,
    stable: StableOption = False,
    details: DetailsOption = False,
    brief: BriefOption = False,
    save_snapshot: SaveOption = None,
    from_snapshot: FromOption = None,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """See what this machine is, who can get in, and what's worth improving. It changes nothing."""
    if ctx.invoked_subcommand is None:
        _show(
            (),
            as_json,
            stable,
            details,
            save_snapshot,
            from_snapshot,
            brief,
            AgentOptions(fmt, detail, max_bytes, finding),
        )


def _add_section(name: str, title: str) -> None:
    def show_section(
        as_json: JsonOption = False,
        stable: StableOption = False,
        details: DetailsOption = True,
        brief: BriefOption = False,
        from_snapshot: FromOption = None,
        fmt: FormatOption = None,
        detail: DetailOption = Detail.normal,
        max_bytes: MaxBytesOption = None,
        finding: FindingOption = None,
    ) -> None:
        options = AgentOptions(fmt, detail, max_bytes, finding)
        _show((name,), as_json, stable, details, None, from_snapshot, brief, options)

    show_section.__doc__ = f"{title}: just this part of the overview."
    app.command(name)(show_section)


for _name, _title in rules.SECTIONS.items():
    _add_section(_name, _title)


@app.command()
def watch() -> None:
    """Warn about new attempts against this machine while this runs. Ctrl+C stops.

    It only reads, and blocks nothing. Nothing is kept: it compares against when it started.
    """
    import time

    from athena.domains.system.overview.watch import POLL_SECONDS
    from athena.domains.system.overview.watch import watch as follow

    console.print(
        Text(
            f"Watching, every {POLL_SECONDS} seconds. It only reads, and blocks nothing. "
            "Ctrl+C stops.",
            style="dim",
        )
    )
    try:
        for new in follow(time.sleep):
            for finding in new:
                style = "bold red" if finding.severity == "high" else "bold yellow"
                stamp = time.strftime("%H:%M:%S")
                console.print(Text(f"{stamp}  {sanitize(finding.title)}", style=style))
                console.print(Text(f"  {sanitize(finding.detail)}"))
    except KeyboardInterrupt:
        console.print("Stopped.")


@trust_app.command("list")
def trust_list(as_json: JsonOption = False) -> None:
    """List the networks you trust."""
    names = collect.trusted_networks()
    if as_json:
        typer.echo(json.dumps(contract.data_envelope("overview", "trust list", names), indent=2))
        return
    console.print(Text("\n".join(map(sanitize, names)) or "None yet."))


@trust_app.command("add")
def trust_add(name: Annotated[str, typer.Argument(help="The network's name.")]) -> None:
    """Say you trust a Wi-Fi network. Athena never adds one by itself."""
    collect.set_trusted([*collect.trusted_networks(), name])
    console.print(Text(f"Trusted: {sanitize(name)}"))


@trust_app.command("remove")
def trust_remove(name: Annotated[str, typer.Argument(help="The network's name.")]) -> None:
    """Stop trusting a Wi-Fi network."""
    collect.set_trusted([item for item in collect.trusted_networks() if item != name])
    console.print(Text(f"Removed: {sanitize(name)}"))
