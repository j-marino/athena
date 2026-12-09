"""An overview report for a person to read, on the command line and in the TUI.

The layout is core's (`athena.core.report_view`): a count of what needs fixing, then each section
with its own counts, worst first. What couldn't be checked is always said, even with --brief, so
that a short list is never mistaken for a clean bill of health. This file only says how the
overview groups its report, and adds what's its own: the practice list and the hint to collect as
root.
"""

from collections.abc import Iterator
from dataclasses import dataclass

from rich.text import Text

from athena.contract import Report
from athena.core import report_view as view
from athena.core.sanitize import sanitize
from athena.domains.system import wording
from athena.domains.system.overview.rules import ROOT_HINT, SECTIONS, section_of

# A check that didn't run, and the finding it qualifies. The note goes with that finding, rather
# than on a line of its own that repeats it.
MERGED = {"bluetooth.devices": "bt.on"}
TIP = "Add --details for every explanation and command. athena overview ssh shows one section."
Section = view.Section


@dataclass
class Overview(view.View):
    practice: tuple[dict, ...] = ()
    needs_root: bool = False


def _section_of_check(check_id: str) -> str:
    name = check_id.split(".")[0]
    return name if name in SECTIONS else "health"


def build(report: Report) -> Overview:
    """Group a report into sections of items, worst first. Everything shown is sanitized here."""
    checks = sorted(report.checks, key=lambda c: c.id)
    grouped = view.build(
        SECTIONS,
        ((section_of(finding.rule), finding) for finding in report.ordered_findings()),
        ((_section_of_check(check.id), check) for check in checks),
        wording.WORDS,
        MERGED,
    )
    needs_root = any(c.status != "ran" and c.reason == "needs_root" for c in checks)
    return Overview(grouped.sections, grouped.words, report.practice, needs_root)


summary = view.summary
heading = view.heading
is_full = view.is_full
items = view.items
lessons = view.lessons


def practice(overview: Overview, unicode: bool | None = None) -> Iterator:
    yield view.Heading("Practise this", "", unicode)
    yield from view.spaced(_practice_item(item) for item in overview.practice)


def _practice_item(item: dict) -> list:
    title = Text(sanitize(item["title"]), style="bold")
    because = f"Because: {sanitize(item['because'])}. {sanitize(item['why'])}"
    return [
        view.Hanging(title, view.BODY, view.label_text("TRY", "bold green")),
        view.Hanging(Text(because, style="dim")),
        view.command(sanitize(item["command"])),
    ]


def footer(overview: Overview, details: bool, brief: bool) -> Iterator:
    """What to do next: collect as root if that would help, and where to learn more."""
    first = [Text(ROOT_HINT, style="green")] if overview.needs_root else []
    yield from view.footer(overview, details, brief, first, TIP)


def renderables(
    report: Report, details: bool = False, brief: bool = False, unicode: bool | None = None
) -> Iterator:
    """The whole overview, for `Console.print`. --brief leaves out only what's fine."""
    overview = build(report)
    yield from view.summary(overview)
    yield from view.body(overview, details, brief, unicode)
    if overview.practice and not brief:
        yield Text()
        yield from practice(overview, unicode)
    yield Text()
    yield from footer(overview, details, brief)


def text(report: Report, details: bool = False, brief: bool = False, width: int = 80) -> str:
    """The overview as plain text, as it would be piped. For tests, and anything without colour."""
    return view.to_text(renderables(report, details, brief), width)
