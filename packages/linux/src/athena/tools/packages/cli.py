"""Command-line interface for package health."""

import json
from dataclasses import replace
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena import __version__, contract
from athena.contract import Report
from athena.core import agent_output, report_view
from athena.core.agent_options import (
    AgentOptions,
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
)
from athena.core.sanitize import sanitize
from athena.domains.system import packages, wording

EXAMPLES = """\
Examples:
athena packages               updates, security fixes and leftovers
athena packages --deep        also look for broken dependencies, which takes about a minute
athena packages --json        the same, for a script or an AI to read

It only uses what your package manager has already downloaded, so nothing goes over the network,
and it says how old that is. It changes nothing. Any command it suggests is yours to run, and it
asks before changing anything. dnf and apt are understood so far."""
app = typer.Typer(epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
# What each check looks at, and why it might not have run, in words. Ids are never shown.
WORDS = replace(
    wording.WORDS,
    subject="Packages",
    names={
        **wording.CHECK_NAMES,
        "packages.unneeded": "which packages may no longer be needed",
        "packages.extras": "which packages come from no repository you have",
        "packages.duplicates": "whether any package is installed twice",
        "packages.broken": "whether any package has broken dependencies",
    },
    reasons={
        **wording.REASONS,
        "slow_add_deep": "it's slow, so add --deep to include it",
        "missing_program": "the package manager isn't on this system",
        "failed": "the package manager couldn't answer, maybe because its data hasn't been "
        "downloaded yet",
    },
    # dnf's history undo can't always put things back as they were, so it's only "may".
    undo_label="Later, this may undo it: ",
)
SECTIONS = {"updates": "Updates", "packages": "Installed packages"}


def _section(name: str) -> str:
    return "updates" if name.startswith("updates.") else "packages"


def _print(report: Report) -> None:
    """The report in core's layout, every explanation shown, as it's short."""
    for error in report.errors:
        console.print(Text(sanitize(error), style="yellow"))
    view = report_view.build(
        SECTIONS,
        ((_section(finding.rule), finding) for finding in report.ordered_findings()),
        ((_section(check.id), check) for check in report.checks),
        WORDS,
    )
    # The footer adds "Learn more: athena explain packages", from the findings' lessons.
    for part in report_view.renderables(view, details=True):
        console.print(part)


@app.callback(invoke_without_command=True)
def main(
    deep: Annotated[
        bool, typer.Option("--deep", help="Also check dependencies. It takes about a minute.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    stable: Annotated[
        bool, typer.Option("--stable", help="With --json, leave out what differs between runs.")
    ] = False,
    from_snapshot: Annotated[
        Path | None, typer.Option("--from-snapshot", help="Use a saved snapshot, reading nothing.")
    ] = None,
    save_snapshot: Annotated[
        Path | None, typer.Option("--save-snapshot", help="Save what was read to this file.")
    ] = None,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """See updates, leftovers and broken packages. It changes nothing."""
    options = AgentOptions(fmt, detail, max_bytes, finding)
    chosen = options.format(as_json)
    as_json = chosen == "json"
    try:
        if from_snapshot:
            raw = json.loads(from_snapshot.expanduser().read_text(encoding="utf-8"))
            snapshot = packages.check_snapshot(raw)
        else:
            if deep and chosen == "text":
                err_console.print(Text("Checking dependencies. This takes about a minute.", "dim"))
            snapshot = packages.collect(deep)
    except (OSError, ValueError, packages.BadSnapshot) as exc:
        message = f"Couldn't read the snapshot: {exc}"
        if chosen == "agent":
            print(agent_output.error("packages", "check", message), end="")
        elif as_json:
            print(json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]}))
        else:
            err_console.print(Text(message, style="red"))
        raise typer.Exit(contract.EXIT_FAILED) from exc
    if save_snapshot:
        save_snapshot.expanduser().write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    report = packages.report(snapshot, __version__)
    if chosen == "agent":
        options.emit(report)
    elif as_json:
        print(report.to_json(stable))
    else:
        _print(report)
    raise typer.Exit(report.exit_code)
