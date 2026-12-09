"""A system report for a person to read, on the command line and in the TUI.

It uses the same status words and layout as the overview (`athena.core.report_view`). What
was measured comes first, since that's the answer, then problems, worst first, then anything that
couldn't be checked.
"""

from collections.abc import Iterator

from rich.text import Text

from athena.contract import Report
from athena.core import report_view as view
from athena.core.sanitize import sanitize
from athena.domains.system.wording import WORDS


def renderables(report: Report) -> Iterator:
    """Everything, with every explanation. Text read from the system goes through sanitize."""
    for error in report.errors:
        yield view.Hanging(Text(sanitize(error), style="yellow"), 0)
    ordered = report.ordered_findings()
    findings = [f for f in ordered if f.severity == "info"]
    findings += [f for f in ordered if f.severity != "info"]
    explained: set[str] = set()
    flags_seen: set = set()
    lessons: dict[str, None] = {}
    statuses = []
    blocks = []
    for finding in findings:
        item = view.item_from_finding(
            finding, flags_seen, "info" if finding.severity == "info" else "", WORDS
        )
        # An explanation several findings share is only shown once.
        if item.detail in explained:
            item.detail = ""
        explained.add(item.detail)
        lessons.update(dict.fromkeys(item.lessons))
        blocks.append(item)
    blocks += [
        view.item_from_check(check, WORDS) for check in report.checks if check.status != "ran"
    ]
    for item in blocks:
        statuses.append(item.status)
        yield from view.render_item(item, True)
        yield Text()
    if statuses:
        yield view.legend(statuses)
    for lesson in lessons:
        yield view.Hanging(Text(f"Learn more: athena explain {lesson}", style="dim"), 0)
