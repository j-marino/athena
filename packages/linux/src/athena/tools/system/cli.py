"""Command-line interface for the system tool."""

from typing import Annotated

import typer
from rich.console import Console

from athena import __version__
from athena.core.agent_options import Options, shared_options
from athena.tools.system.render import renderables

EXAMPLES = """\
Examples:
athena system boot                     what took the time on your last boot
athena system bottlenecks              what's holding your machine back right now
athena system journal                  this boot's warnings and errors, grouped
athena system storage                  disk health, space, mounts, RAID, TRIM and swap
athena system services                 why services fail, and what needs a restart
athena system changes                  what changed lately, and just before a failure
athena system boot --json              the same, for a script or an AI to read
athena system boot --format agent      short lines for an AI agent
athena system boot --save-snapshot f   keep what was read, to compare or share
athena system boot --from-snapshot f   the answer from a saved snapshot

These only read. Athena changes nothing, and any command it suggests is yours to run."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()


@app.callback()
def main() -> None:
    """See how this Linux machine is doing, and learn why. It changes nothing."""


@app.command()
@shared_options("stable", "save_snapshot", "from_snapshot")
def boot(options: Options) -> None:
    """What took the time on your last boot, and what each stage is."""
    from athena.domains.system import boot as checks

    _show("boot", checks, checks.collect, options)


@app.command()
@shared_options("stable", "save_snapshot", "from_snapshot")
def bottlenecks(
    options: Options,
    window: Annotated[float, typer.Option("--window", help="Seconds to measure, 1 to 30.")] = 3.0,
) -> None:
    """What's holding your machine back right now, measured over a few seconds."""
    from athena.domains.system import bottlenecks as checks

    _show("bottlenecks", checks, lambda: checks.collect(window), options)


@app.command()
@shared_options("stable", "save_snapshot", "from_snapshot")
def journal(options: Options) -> None:
    """This boot's warnings and errors, with repeats grouped and counted."""
    from athena.domains.system import journal as checks

    _show("journal", checks, checks.collect, options)


@app.command()
@shared_options("stable", "save_snapshot", "from_snapshot")
def storage(options: Options) -> None:
    """Disk health, filesystem space, mounts, RAID, btrfs, TRIM and swap without root."""
    from athena.domains.system import storage as checks

    _show("storage", checks, checks.collect, options)


@app.command()
@shared_options("stable", "save_snapshot", "from_snapshot")
def services(options: Options) -> None:
    """Why services fail, which ones loop or need a restart, and what still runs old files."""
    from athena.domains.system import services as checks

    _show("services", checks, checks.collect, options)


@app.command()
@shared_options("stable", "save_snapshot", "from_snapshot")
def changes(
    options: Options,
    since: Annotated[
        str, typer.Option("--since", help="How far back: 12h, 7d or 2w. At most 90 days.")
    ] = "7d",
) -> None:
    """What changed here lately: packages, settings and restarts, and what came before a failure."""
    from athena.domains.system import changes as checks

    try:
        period = checks.parse_period(since)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--since") from exc
    _show("changes", checks, lambda: checks.collect(period), options)


def _show(command: str, checks, collect, options: Options) -> None:
    snapshot = options.snapshot("system", command, checks.check_snapshot, collect)
    report = checks.report(snapshot, __version__)
    options.show(report, lambda: renderables(report), console)
    # Measuring is a look at this moment, so what it finds is never a failed check.
    if command != "bottlenecks":
        raise typer.Exit(report.exit_code)
