"""Text output for recon, shared by the CLI and the TUI. Pure: a report in, Rich text out.

Everything shown from a finding may hold text a device or network chose, so it all goes through
`sanitize` and plain `Text(...)`, never markup.
"""

import shlex
from collections.abc import Iterator

from rich.text import Text

from athena.contract import SEVERITY_ORDER, Check, Finding, Report
from athena.core.sanitize import sanitize
from athena.domains.recon.report import judge
from athena.domains.recon.sections import SECTIONS

_STYLES = {"high": "bold red", "medium": "bold yellow", "low": "yellow", "info": "cyan"}


def finding_lines(finding: Finding) -> Iterator[Text]:
    yield Text(sanitize(finding.title), style=_STYLES.get(finding.severity, ""))
    for line in sanitize(finding.detail).splitlines():
        yield Text(f"  {line}")
    for action in finding.actions:
        # Quoted as a shell would need it, so a pasted `sh -c '... > file'` still works.
        yield Text(f"  {sanitize(shlex.join(action.argv))}", style="green")


def unchecked_lines(checks: list[Check]) -> Iterator[Text]:
    """The "What I couldn't check" part: every check that was skipped or failed, and why."""
    missed = [check for check in checks if check.status != "ran"]
    if missed:
        yield Text("What I couldn't check", style="bold")
        for check in missed:
            yield Text(f"  {check.status}: {sanitize(check.reason)}", style="dim")


def renderables(snapshot: dict, report: Report) -> Iterator[Text]:
    judged = judge(snapshot)
    for name, (findings, checks) in judged.items():
        yield Text(SECTIONS[name].TITLE, style="bold underline")
        for finding in sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.rule, f.id)):
            yield from finding_lines(finding)
        if not findings and all(check.status != "ran" for check in checks):
            yield Text("  Nothing was checked here, so nothing is claimed.", style="dim")
        yield from unchecked_lines(checks)
        yield Text("")
    if report.status != "ok":
        yield Text("Some of this wasn't checked. See each section's list above.", style="dim")
