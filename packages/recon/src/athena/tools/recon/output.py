"""What every recon command shares: its options, and printing a report as text or JSON.

Section CLI files (`cli_usb.py`, `cli_connections.py` and so on) call `show`, so each prints the
same way, and none needs to edit another's file. The text is core's report layout
(`athena.core.report_view`, through `domains/recon/render.py`).
"""

from collections.abc import Sequence
from typing import NoReturn

from rich.console import Console

from athena import __version__, contract
from athena.core import agent_options
from athena.core.agent_options import Options
from athena.domains.recon import render, report

console = Console()
err_console = Console(stderr=True)


def fail(message: str, as_json: bool, code: int = contract.EXIT_FAILED) -> NoReturn:
    agent_options.fail("recon", "", message, "json" if as_json else "text", code)


def show(
    chosen: Sequence[str],
    command: str,
    options: Options,
    sections: dict[str, dict] | None = None,
    details: bool | None = None,
) -> None:
    """Read (or load) the chosen sections, judge them, and print the report.

    `sections` holds what each section needs to collect, like the radio's names. `details` left as
    None means: in full for one section, and short for all of them, as the overview does.
    """

    def check(raw: dict) -> dict:
        found = report.check_snapshot(raw)
        kept = {name: data for name, data in found["sections"].items() if name in chosen}
        return {**found, "sections": kept}

    def text():
        full = len(chosen) == 1 if details is None else details
        return render.renderables(report.judge(snapshot), full, options.brief)

    snapshot = options.snapshot("recon", command, check, lambda: report.collect(chosen, sections))
    options.show(report.build(snapshot, command, __version__), text, console)
