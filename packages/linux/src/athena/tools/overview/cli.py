"""Command-line interface for the overview."""

import json
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena import __version__, contract
from athena.core.agent_options import JsonOption, Options, shared_options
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


def _show(sections: tuple[str, ...], options: Options) -> None:
    snapshot = options.snapshot("overview", "read", collect.check_snapshot, collect.collect)
    report = rules.report(snapshot, sections, __version__)
    options.show(report, lambda: renderables(report, options.details, options.brief), console)


@app.callback()
@shared_options("stable", "save_snapshot", "from_snapshot", "details", "brief")
def main(ctx: typer.Context, options: Options) -> None:
    """See what this machine is, who can get in, and what's worth improving. It changes nothing."""
    if ctx.invoked_subcommand is None:
        _show((), options)


def _add_section(name: str, title: str) -> None:
    @shared_options("stable", "from_snapshot", "details", "brief", details=True)
    def show_section(options: Options) -> None:
        _show((name,), options)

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
