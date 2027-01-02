"""Command-line interface for package health."""

from collections.abc import Iterator
from dataclasses import replace
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena import __version__
from athena.contract import Report
from athena.core import report_view
from athena.core.agent_options import Options, shared_options
from athena.core.sanitize import sanitize
from athena.domains.system import packages, wording

EXAMPLES = """\
Examples:
athena packages               updates, security fixes and leftovers
athena packages --deep        also look for broken dependencies, which takes about a minute
athena packages --json        the same, for a script or an AI to read

It only uses what your package manager has already downloaded, so nothing goes over the network,
and it says how old that is. It changes nothing. Any command it suggests is yours to run, and it
asks before changing anything. dnf, apt, pacman, zypper and apk are understood so far."""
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
        "no_backend": "Athena doesn't read this system's package manager yet",
        "not_marked": "the package manager doesn't mark which updates fix security problems",
        "no_package_lists": "a repository's package list was never downloaded",
        "expired_data": "some repository data has expired, so what's missing can't be known",
        "failed": "the package manager couldn't answer, maybe because its data hasn't been "
        "downloaded yet",
    },
    # dnf's history undo can't always put things back as they were, so it's only "may".
    undo_label="Later, this may undo it: ",
)
SECTIONS = {"updates": "Updates", "packages": "Installed packages"}


def _section(name: str) -> str:
    return "updates" if name.startswith("updates.") else "packages"


def _renderables(report: Report) -> Iterator:
    """The report in core's layout, every explanation shown, as it's short."""
    for error in report.errors:
        yield Text(sanitize(error), style="yellow")
    view = report_view.build(
        SECTIONS,
        ((_section(finding.rule), finding) for finding in report.ordered_findings()),
        ((_section(check.id), check) for check in report.checks),
        WORDS,
    )
    # The footer adds "Learn more: athena explain packages", from the findings' lessons.
    yield from report_view.renderables(view, details=True)


@app.callback(invoke_without_command=True)
@shared_options("stable", "save_snapshot", "from_snapshot")
def main(
    options: Options,
    deep: Annotated[
        bool, typer.Option("--deep", help="Also check dependencies. It takes about a minute.")
    ] = False,
) -> None:
    """See updates, leftovers and broken packages. It changes nothing."""

    def collect() -> dict:
        if deep and options.chosen == "text":
            err_console.print(Text("Checking dependencies. This takes about a minute.", "dim"))
        return packages.collect(deep)

    snapshot = options.snapshot("packages", "check", packages.check_snapshot, collect)
    report = packages.report(snapshot, __version__)
    options.show(report, lambda: _renderables(report), console)
    raise typer.Exit(report.exit_code)
