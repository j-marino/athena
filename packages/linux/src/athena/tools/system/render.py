"""A report as lines of text, for both the command line and the TUI."""

from collections.abc import Iterator

from athena.contract import Finding, Report
from athena.core import flag_notes
from athena.core.sanitize import sanitize

_MARKS = {"high": "!!", "medium": "!", "low": "-", "info": ""}
STYLES = {"high": "bold red", "medium": "bold yellow", "low": "bold", "info": "bold"}


def lines(report: Report) -> Iterator[tuple[int, str, str]]:
    """Indent, text and style. Everything read from the system goes through sanitize.

    The overview comes first, then problems, worst first. An explanation or lesson that several
    findings share is only shown once.
    """
    for error in report.errors:
        yield 0, sanitize(error), "yellow"
    ordered = report.ordered_findings()
    findings = [f for f in ordered if f.severity == "info"]
    findings += [f for f in ordered if f.severity != "info"]
    explained: set[str] = set()
    flags_seen: set = set()
    lessons: dict[str, None] = {}
    for finding in findings:
        yield from _finding(finding, explained, flags_seen)
        lessons.update(dict.fromkeys(finding.lessons))
    for check in report.checks:
        if check.status != "ran":
            yield 0, f"Not checked: {sanitize(check.id)} ({sanitize(check.reason)})", "yellow"
    for lesson in lessons:
        yield 0, f"Learn more: athena explain {sanitize(lesson)}", "dim"


def _finding(finding: Finding, explained: set[str], flags_seen: set) -> Iterator:
    mark = _MARKS[finding.severity]
    title = sanitize(finding.title)
    yield 0, f"{mark} {title}" if mark else title, STYLES[finding.severity]
    detail = sanitize(finding.detail)
    if detail not in explained:
        explained.add(detail)
        yield 2, detail, ""
    for action in finding.actions:
        command = " ".join(sanitize(word) for word in action.argv)
        yield 2, f"$ {command}", "cyan"
        notes = flag_notes.short_line(command, flags_seen) if flag_notes.enabled() else ""
        if notes:
            yield 4, sanitize(notes), "dim"
    yield 0, "", ""
