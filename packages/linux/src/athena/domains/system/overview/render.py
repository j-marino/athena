"""An overview report as lines of text, for both the command line and the TUI."""

from collections.abc import Iterator

from athena.contract import Report
from athena.core import flag_notes
from athena.core.sanitize import sanitize
from athena.domains.system.overview.rules import ROOT_HINT, SECTIONS, section_of

_MARKS = {"high": "!!", "medium": "!", "low": "-", "info": " "}
STYLES = {"high": "bold red", "medium": "bold yellow", "low": "bold", "info": ""}
_REASONS = {
    "needs_root": "needs root",
    "missing_program": "the program for it isn't installed",
    "not_built_yet": "Athena can't check this yet",
    "cannot_read_logs": "your account can't read the system logs",
    "firewall_not_logging": "your firewall doesn't log what it blocks. To turn that on: "
    "sudo firewall-cmd --set-log-denied=unicast",
    "timeout": "it took too long",
    "failed": "the check failed",
    "unreadable": "the result couldn't be read",
    "not_in_this_kernel": "this kernel doesn't report it",
}


def lines(report: Report, details: bool = False) -> Iterator[tuple[int, str, str]]:
    """Indent, text and style. One line per finding, unless it needs attention or you ask.

    Problems go first in each section. What couldn't be checked is always said, so that a short list
    is never mistaken for a clean bill of health.
    """
    ordered = report.ordered_findings()
    worst = [f for f in ordered if f.severity in ("high", "medium")]
    if worst:
        yield 0, f"{len(worst)} worth a look. Details below each one.", "bold"
    else:
        yield 0, "Nothing here needs attention now.", "bold"
    explained: set = set()
    needs_root = False
    lessons: dict[str, None] = {}
    for section, title in SECTIONS.items():
        found = [f for f in ordered if section_of(f.rule) == section]
        skipped = [c for c in report.checks if c.id.split(".")[0] == section and c.status != "ran"]
        if not found and not skipped:
            continue
        yield 0, "", ""
        yield 0, title, "bold cyan"
        for finding in found:
            mark = _MARKS[finding.severity]
            yield 1, f"{mark} {sanitize(finding.title)}", STYLES[finding.severity]
            if details or finding.severity in ("high", "medium"):
                yield 4, sanitize(finding.detail), ""
                for action in finding.actions:
                    command = " ".join(sanitize(word) for word in action.argv)
                    yield 4, f"{sanitize(action.title)}: {command}", "cyan"
                    notes = (
                        flag_notes.short_line(command, explained) if flag_notes.enabled() else ""
                    )
                    if notes:
                        yield 6, sanitize(notes), "dim"
                    if action.undo:
                        undo = " ".join(sanitize(word) for word in action.undo)
                        yield 6, f"To undo: {undo}", "dim"
                lessons.update(dict.fromkeys(finding.lessons))
        for check in skipped:
            reason = _REASONS.get(check.reason, sanitize(check.reason) or "unknown")
            needs_root = needs_root or check.reason == "needs_root"
            yield 1, f"? Not checked: {sanitize(check.id)} ({reason})", "yellow"
    if report.practice:
        yield 0, "", ""
        yield 0, "Practise this", "bold cyan"
        for item in report.practice:
            yield 1, f"- {sanitize(item['title'])}", ""
            yield 3, f"Because: {sanitize(item['because'])}. {sanitize(item['why'])}", "dim"
            yield 3, sanitize(item["command"]), "cyan"
    yield 0, "", ""
    if needs_root:
        yield 0, ROOT_HINT, "green"
    if not details:
        yield (
            0,
            "Add --details for every explanation. athena overview ssh shows one section.",
            "dim",
        )
    for lesson in lessons:
        yield 0, f"Learn more: athena explain {sanitize(lesson)}", "dim"
