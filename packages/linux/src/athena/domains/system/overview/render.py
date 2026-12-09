"""An overview report for a person to read, on the command line and in the TUI.

It starts with a count of what needs fixing, then gives each section a heading with its own counts.
Within a section the worst comes first, then what couldn't be checked, then what's fine, one line
each. What couldn't be checked is always said, even with --brief, so that a short list is never
mistaken for a clean bill of health.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from io import StringIO

from rich.console import Console
from rich.text import Text

from athena.contract import Report
from athena.core.sanitize import sanitize
from athena.domains.system import report_view as view
from athena.domains.system.overview.rules import ROOT_HINT, SECTIONS, section_of

# A check that didn't run, and the finding it qualifies. The note goes with that finding, rather
# than on a line of its own that repeats it.
MERGED = {"bluetooth.devices": "bt.on"}


@dataclass
class Section:
    name: str
    title: str
    items: list[view.Item]
    unchecked: int = 0

    @property
    def counts(self) -> dict[str, int]:
        return view.counts(self.items, self.unchecked)

    def shown(self, include_ok: bool = True) -> list[view.Item]:
        return [item for item in self.items if include_ok or item.status in view.ATTENTION]


@dataclass
class Overview:
    sections: list[Section]
    practice: tuple[dict, ...] = ()
    needs_root: bool = False

    @property
    def counts(self) -> dict[str, int]:
        total = dict.fromkeys(view.ORDER, 0)
        for section in self.sections:
            for status, number in section.counts.items():
                total[status] += number
        return total


def build(report: Report) -> Overview:
    """Group a report into sections of items, worst first. Everything shown is sanitized here."""
    flags_seen: set = set()
    by_section: dict[str, list] = {name: [] for name in SECTIONS}
    by_rule: dict[str, view.Item] = {}
    for finding in report.ordered_findings():
        item = view.item_from_finding(finding, flags_seen)
        by_section[section_of(finding.rule)].append(item)
        by_rule.setdefault(finding.rule, item)
    unchecked = dict.fromkeys(SECTIONS, 0)
    needs_root = False
    for check in sorted(report.checks, key=lambda c: c.id):
        if check.status == "ran":
            continue
        name = check.id.split(".")[0]
        name = name if name in SECTIONS else "health"
        unchecked[name] += 1
        needs_root = needs_root or check.reason == "needs_root"
        owner = by_rule.get(MERGED.get(check.id, ""))
        if owner:
            owner.unchecked.append(view.unchecked_sentence(check))
            view.add_check_steps(owner, check)
            if owner.status == "ok":
                owner.status = "unknown"
        else:
            by_section[name].append(view.item_from_check(check))
    sections = [
        Section(name, title, view.sort_items(by_section[name]), unchecked[name])
        for name, title in SECTIONS.items()
        if by_section[name]
    ]
    return Overview(sections, report.practice, needs_root)


def summary(overview: Overview) -> Iterator:
    """The first lines: what needs doing, in numbers, and the key to the status words."""
    found = overview.counts
    yield view.Hanging(Text(f"This machine: {view.count_words(found)}.", style="bold"), 0)
    yield view.legend(s for s, n in found.items() if n)


def heading(section: Section, unicode: bool | None = None) -> view.Heading:
    return view.Heading(section.title, view.count_labels(section.counts), unicode)


def is_full(item: view.Item, details: bool) -> bool:
    """Whether an item shows its explanation, or only its title."""
    return details or item.status in ("urgent", "fix", "unknown")


def spaced(blocks: Iterator[list]) -> Iterator:
    """Blocks with a blank line around any that take more than one line, so each stands apart."""
    previous_long = False
    for number, lines in enumerate(blocks):
        long = len(lines) > 1
        if number and (long or previous_long):
            yield Text()
        yield from lines
        previous_long = long


def items(chosen: list[view.Item], details: bool) -> Iterator:
    return spaced(list(view.render_item(item, is_full(item, details))) for item in chosen)


def practice(overview: Overview, unicode: bool | None = None) -> Iterator:
    yield view.Heading("Practise this", "", unicode)
    yield from spaced(_practice_item(item) for item in overview.practice)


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
    if overview.needs_root:
        yield view.Hanging(Text(ROOT_HINT, style="green"), 0)
    hidden = overview.counts["ok"]
    if brief and hidden:
        yield view.Hanging(
            Text(f"{hidden} fine items aren't shown. Leave out --brief to see them.", style="dim"),
            0,
        )
    if not details:
        yield view.Hanging(
            Text(
                "Add --details for every explanation and command. "
                "athena overview ssh shows one section.",
                style="dim",
            ),
            0,
        )
    if not brief:
        for lesson in lessons(overview, details):
            yield view.Hanging(Text(f"Learn more: athena explain {lesson}", style="dim"), 0)


def lessons(overview: Overview, details: bool) -> list[str]:
    """Lessons for the items explained in full, each once, so a title alone doesn't add one."""
    found: dict[str, None] = {}
    for section in overview.sections:
        for item in section.items:
            if is_full(item, details):
                found.update(dict.fromkeys(item.lessons))
    return list(found)


def renderables(
    report: Report, details: bool = False, brief: bool = False, unicode: bool | None = None
) -> Iterator:
    """The whole overview, for `Console.print`. --brief leaves out only what's fine."""
    overview = build(report)
    yield from summary(overview)
    for section in overview.sections:
        chosen = section.shown(include_ok=not brief)
        if not chosen:
            continue
        yield Text()
        yield heading(section, unicode)
        yield from items(chosen, details)
    if overview.practice and not brief:
        yield Text()
        yield from practice(overview, unicode)
    yield Text()
    yield from footer(overview, details, brief)


def text(report: Report, details: bool = False, brief: bool = False, width: int = 80) -> str:
    """The overview as plain text, as it would be piped. For tests, and anything without colour."""
    out = StringIO()
    console = Console(file=out, width=width, no_color=True, color_system=None, highlight=False)
    for part in renderables(report, details, brief):
        console.print(part)
    return out.getvalue()
