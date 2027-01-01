"""The one layout for every big findings report, on the command line and in the TUI.

A report reads the same in every tool: a count of what needs doing and a key to the status words,
then a heading per section with that section's own counts, then its items, worst first. Each item
starts with a status word in a fixed column, so colour is only ever extra: piped, with NO_COLOR or
for someone who can't tell red from green, nothing is lost, and away from a colour terminal the
text is plain ASCII.

A tool uses it in a few lines. It names its sections, pairs each finding and check with one, and
says how to name its checks in plain words:

    from athena.core import report_view as rv

    WORDS = rv.Words(subject="Recon", names={"recon.radio.wifi": "the Wi-Fi networks nearby"})
    view = rv.build({"radio": "Radio"}, [("radio", finding)], [("radio", check)], WORDS)
    for part in rv.renderables(view, details=False, brief=False):
        console.print(part)

`athena.tui.report_view` puts the same view on a page. The pieces `renderables` is made of
(`summary`, `body`, `footer` and so on) are there for a tool that adds something of its own, like
the overview's hint to collect as root.

What each item shows:

- Its title, after its status word. Notes and fine items are one line unless `details`, and
  urgent, fix and unknown items always show their explanation.
- Its detail, wrapped under the title. A detail can have several lines. A line starting with a
  label such as `Saw:`, `Means:` or `Do:` shows the label in bold, and a line that starts with
  spaces, like `  - a list item`, keeps them and wraps under its own text. So a long detail
  written as Saw / Means / Do reads as three short paragraphs.
- What to do, apart from what it means: `> Title:` then `$ command` on its own line.

Couldn't-check items are always shown, even with `--brief`, and always in words. A check id or
reason code the tool hasn't named is never printed: it reads "one of the checks in this section"
and "it couldn't be read". Everything from a report goes through `sanitize` and plain `Text(...)`,
never markup, since names and log lines in it were chosen by someone else.
"""

import shlex
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from io import StringIO

from rich.console import Console, ConsoleOptions, RenderResult
from rich.text import Text

from athena.contract import Check, Finding
from athena.core import flag_notes
from athena.core.sanitize import sanitize

# Each status: the word shown, its colour, and what it means, for the key.
STATUS = {
    "urgent": ("URGENT", "bold reverse red", "act on this soon"),
    "fix": ("FIX", "bold yellow", "worth fixing"),
    "note": ("NOTE", "bold cyan", "worth knowing"),
    "unknown": ("UNKNOWN", "bold magenta", "couldn't check"),
    "ok": ("OK", "green", "fine"),
    "info": ("INFO", "bold", "measured"),
}
# The worst first. This is the order items take within a section.
ORDER = ("urgent", "fix", "note", "unknown", "ok", "info")
ATTENTION = ("urgent", "fix", "note", "unknown")
# What --brief leaves out. Never "unknown": a short list mustn't look like a clean bill of health.
FINE = ("ok", "info")
BY_SEVERITY = {"high": "urgent", "medium": "fix", "low": "note", "info": "ok"}
INDENT = 2
LABEL = 9  # The widest word, UNKNOWN, and two spaces.
BODY = INDENT + LABEL
# Words that start a paragraph of a detail, shown in bold. Findings written as Saw / Means / Do use
# the first three. Anything else is shown as it is.
DETAIL_LABELS = ("Saw:", "Means:", "Do:", "Careful:", "What it can't do:")


@dataclass(frozen=True)
class Words:
    """How one tool's report talks: its checks' names, why they didn't run, and its summary.

    `names` and `reasons` turn check ids and reason codes into words. With `plain_reasons`, a
    reason Athena has no words for is already a sentence, and is shown as it is. `fine` is the
    status an info finding gets: "ok" where info means all is well, "info" where it's something
    seen, and `info_meaning` and `info_count` then say what that is, in the key and the counts.
    """

    subject: str = "This machine"
    names: Mapping[str, str] = field(default_factory=dict)
    reasons: Mapping[str, str] = field(default_factory=dict)
    plain_reasons: bool = False
    # Read-only ways to check something yourself: by reason code, and by check id.
    check_yourself: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    check_commands: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    fine: str = "ok"
    info_meaning: str = ""
    info_count: str = ""
    # Quote commands as a shell would need them, so a pasted `sh -c '... > file'` still works.
    shell_quote: bool = False
    # What comes before an action's undo command, for a tool whose undo isn't certain.
    undo_label: str = "To undo: "


WORDS = Words()


@dataclass
class Step:
    """Something a person could do: a short title, the command, and what its flags mean."""

    title: str
    command: str
    notes: str = ""
    undo: str = ""
    undo_label: str = "To undo: "


@dataclass
class Item:
    status: str
    title: str
    detail: str = ""
    steps: list[Step] = field(default_factory=list)
    # Plain sentences about what couldn't be checked for this item.
    unchecked: list[str] = field(default_factory=list)
    lessons: tuple[str, ...] = ()


def check_name(check: Check, words: Words = WORDS) -> str:
    return words.names.get(check.id, "one of the checks in this section")


def reason_text(reason: str, words: Words = WORDS) -> str:
    """Why a check didn't run, finishing "because ...". Codes nobody named are never shown."""
    if reason in words.reasons:
        return words.reasons[reason]
    return "it couldn't be read"


def _plain_reason(check: Check, words: Words) -> str:
    """A whole sentence, for a tool whose reasons are already written for a person."""
    if words.plain_reasons and check.reason and check.reason not in words.reasons:
        return sanitize(check.reason)
    return ""


def unchecked_sentence(check: Check, words: Words = WORDS) -> str:
    plain = _plain_reason(check, words)
    if plain:
        return f"Couldn't check {check_name(check, words)}. {plain}"
    return f"Couldn't check {check_name(check, words)}, because {reason_text(check.reason, words)}."


def item_from_finding(
    finding: Finding, flags_seen: set, status: str = "", words: Words = WORDS
) -> Item:
    """An item for a finding. `flags_seen` stops the same flag being explained twice."""
    steps = []
    for action in finding.actions:
        argv = [sanitize(word) for word in action.argv]
        command = shlex.join(argv) if words.shell_quote else " ".join(argv)
        notes = flag_notes.short_line(command, flags_seen) if flag_notes.enabled() else ""
        undo = " ".join(sanitize(word) for word in action.undo)
        title = sanitize(action.title)
        steps.append(Step(title, command, sanitize(notes), undo, words.undo_label))
    severity = BY_SEVERITY[finding.severity]
    return Item(
        status or (words.fine if severity == "ok" else severity),
        sanitize(finding.title),
        sanitize(finding.detail),
        steps,
        lessons=tuple(sanitize(lesson) for lesson in finding.lessons),
    )


def item_from_check(check: Check, words: Words = WORDS) -> Item:
    """An item for a check that didn't run, with no finding to attach it to."""
    name = check_name(check, words)
    because = _plain_reason(check, words) or (
        f"Not checked, because {reason_text(check.reason, words)}."
    )
    item = Item("unknown", name[0].upper() + name[1:], because)
    add_check_steps(item, check, words)
    return item


def add_check_steps(item: Item, check: Check, words: Words = WORDS) -> None:
    for step in (words.check_yourself.get(check.reason), words.check_commands.get(check.id)):
        if step:
            item.steps.append(Step(*step))


def sort_items(items: Iterable[Item]) -> list[Item]:
    """Worst first. Python's sort is stable, so items of one status keep the report's order."""
    return sorted(items, key=lambda item: ORDER.index(item.status))


def counts(items: Iterable[Item], unchecked: int) -> dict[str, int]:
    """How many of each status. Anything that couldn't be checked is counted once per check."""
    found = dict.fromkeys(ORDER, 0)
    for item in items:
        if item.status != "unknown":
            found[item.status] += 1
    found["unknown"] = unchecked
    return found


def count_words(found: dict[str, int], words: Words = WORDS) -> str:
    """Like "3 things to fix, 2 worth knowing, 9 fine, 1 couldn't check"."""
    fix = found["urgent"] + found["fix"]
    parts = [f"{fix} {'thing' if fix == 1 else 'things'} to fix" if fix else "Nothing to fix"]
    if found["urgent"]:
        parts[-1] += f" ({found['urgent']} urgent)"
    if found["note"]:
        parts.append(f"{found['note']} worth knowing")
    if found["ok"]:
        parts.append(f"{found['ok']} fine")
    if found["info"]:
        parts.append(f"{found['info']} {words.info_count or 'measured'}")
    if found["unknown"]:
        parts.append(f"{found['unknown']} couldn't check")
    return ", ".join(parts)


def count_labels(found: dict[str, int]) -> str:
    """The same counts in the status words, short enough for a heading: "1 fix, 2 ok"."""
    return ", ".join(
        f"{found[status]} {STATUS[status][0].lower()}" for status in ORDER if found[status]
    )


# ---- Grouping a report into sections


@dataclass
class Section:
    name: str
    title: str
    items: list[Item]
    unchecked: int = 0

    @property
    def counts(self) -> dict[str, int]:
        return counts(self.items, self.unchecked)

    def shown(self, include_ok: bool = True) -> list[Item]:
        """Its items, or with `include_ok=False` only those that need attention."""
        return [item for item in self.items if include_ok or item.status in ATTENTION]

    @property
    def fine(self) -> list[Item]:
        return [item for item in self.items if item.status not in ATTENTION]


@dataclass
class View:
    """A report grouped for a person: its sections in order, and how the tool talks."""

    sections: list[Section]
    words: Words = WORDS

    @property
    def counts(self) -> dict[str, int]:
        total = dict.fromkeys(ORDER, 0)
        for section in self.sections:
            for status, number in section.counts.items():
                total[status] += number
        return total


def build(
    sections: Mapping[str, str],
    findings: Iterable[tuple[str, Finding]],
    checks: Iterable[tuple[str, Check]] = (),
    words: Words = WORDS,
    merged: Mapping[str, str] | None = None,
) -> View:
    """Group findings and checks into sections, worst first. Everything shown is sanitized here.

    `sections` maps each section's name to its title, in the order shown. `findings` and `checks`
    pair each with the name of its section. Only checks that didn't run are shown. `merged` maps a
    check id to a finding's rule: that check's note joins the finding instead of getting a line of
    its own, and an OK finding with such a note becomes UNKNOWN. Sections with nothing are left
    out.
    """
    merged = merged or {}
    flags_seen: set = set()
    by_section: dict[str, list[Item]] = {name: [] for name in sections}
    by_rule: dict[str, Item] = {}
    for name, finding in findings:
        item = item_from_finding(finding, flags_seen, words=words)
        by_section[name].append(item)
        by_rule.setdefault(finding.rule, item)
    unchecked = dict.fromkeys(sections, 0)
    for name, check in checks:
        if check.status == "ran":
            continue
        unchecked[name] += 1
        owner = by_rule.get(merged.get(check.id, ""))
        if owner:
            owner.unchecked.append(unchecked_sentence(check, words))
            add_check_steps(owner, check, words)
            if owner.status in FINE:
                owner.status = "unknown"
        else:
            by_section[name].append(item_from_check(check, words))
    return View(
        [
            Section(name, title, sort_items(by_section[name]), unchecked[name])
            for name, title in sections.items()
            if by_section[name]
        ],
        words,
    )


# ---- Rich pieces


class Legend:
    """The key to the status words, only for those used. A line only breaks between entries."""

    def __init__(self, statuses: Iterable[str], words: Words = WORDS) -> None:
        used = set(statuses)
        self.shown = [status for status in ORDER if status in used]
        self.words = words

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        line = Text("Key:", style="dim")
        for number, status in enumerate(self.shown):
            word, style, meaning = STATUS[status]
            if status == "info" and self.words.info_meaning:
                meaning = self.words.info_meaning
            entry = Text(word, style=style) + Text(f" = {meaning}", style="dim")
            comma = "," if number < len(self.shown) - 1 else ""
            entry.append(comma, style="dim")
            if line.cell_len + 1 + entry.cell_len > options.max_width and line.plain != "Key:":
                yield line
                line = Text("    ") + entry
            else:
                line = line + Text(" ") + entry
        yield line


def legend(statuses: Iterable[str], words: Words = WORDS) -> Legend:
    return Legend(statuses, words)


def _fancy(console: Console, options: ConsoleOptions, unicode: bool | None) -> bool:
    """Box-drawing lines only on a real colour terminal. Piped or NO_COLOR, plain ASCII."""
    if unicode is not None:
        return unicode
    return console.is_terminal and not console.no_color and not options.ascii_only


class Hanging:
    """Text wrapped to the width, each line indented, with an optional label on the first line.

    Rich's own padding fills lines out with spaces. This doesn't, so piped text has no trailing
    whitespace, and wrapped lines line up under the first.
    """

    def __init__(self, body: Text, indent: int = BODY, label: Text | None = None) -> None:
        self.body, self.indent, self.label = body, indent, label

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        width = max(20, options.max_width - self.indent)
        wrapped = self.body.wrap(console, width) if self.body.plain else [Text()]
        for number, line in enumerate(wrapped):
            if number == 0 and self.label is not None:
                prefix = self.label.copy()
                prefix.pad_right(max(0, self.indent - prefix.cell_len))
            else:
                prefix = Text(" " * self.indent)
            line.rstrip()
            yield (prefix + line) if line.plain else Text(prefix.plain.rstrip(), style=prefix.style)


class Heading:
    """A section's name on a line of its own, with its counts at the right end."""

    def __init__(self, title: str, summary: str = "", unicode: bool | None = None) -> None:
        self.title, self.summary, self.unicode = title, summary, unicode

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        bar = "─" if _fancy(console, options, self.unicode) else "="
        width = options.max_width
        start = Text(bar * 2 + " ", style="cyan") + Text(self.title, style="bold cyan") + " "
        end = Text(" " + self.summary + " ", style="dim") + Text(bar * 2, style="cyan")
        fill = width - start.cell_len - end.cell_len
        if not self.summary:
            yield start + Text(bar * max(2, width - start.cell_len), style="cyan")
        elif fill >= 2:
            yield start + Text(bar * fill, style="cyan") + end
        else:
            # Too narrow for both on one line: the counts go underneath.
            yield start + Text(bar * max(2, width - start.cell_len), style="cyan")
            yield Hanging(Text(self.summary, style="dim"), INDENT)


def label_text(word: str, style: str) -> Text:
    return Text(" " * INDENT) + Text(word, style=style)


def label(status: str) -> Text:
    word, style, _meaning = STATUS[status]
    return label_text(word, style)


def detail_lines(detail: str, indent: int = BODY) -> Iterator[Hanging]:
    """A detail, one paragraph per line, so Saw / Means / Do and short lists keep their shape.

    A line that starts with spaces keeps them, and a list item's text wraps under itself, after
    its `- `. A line starting with one of `DETAIL_LABELS` shows the label in bold.
    """
    for line in detail.split("\n"):
        stripped = line.lstrip(" ")
        extra = len(line) - len(stripped)
        if stripped.startswith("- "):
            marker, stripped = Text(" " * (indent + extra) + "- "), stripped[2:]
            yield Hanging(Text(stripped), indent + extra + 2, marker)
            continue
        found = next((word for word in DETAIL_LABELS if stripped.startswith(word)), "")
        body = Text(found, style="bold") + Text(stripped[len(found) :]) if found else Text(stripped)
        yield Hanging(body, indent + extra)


def render_item(item: Item, full: bool) -> Iterator:
    """One item. `full` adds its explanation and what to do. What wasn't checked always shows."""
    quiet = item.status in FINE and not full
    yield Hanging(Text(item.title, style="dim" if quiet else "bold"), BODY, label(item.status))
    if full and item.detail:
        yield from detail_lines(item.detail)
    for sentence in item.unchecked:
        yield Hanging(Text(sentence, style="magenta"))
    if full or item.unchecked or item.status == "unknown":
        yield from render_steps(item.steps)


def render_steps(steps: list[Step], indent: int = BODY) -> Iterator:
    """What to do, set apart from what it means: a title, then the command on its own line.

    A command that wraps carries on under its first word, not under the `$`.
    """
    for step in steps:
        pointer = Text(" " * indent + "> ", style="bold")
        yield Hanging(Text(f"{step.title}:", style="bold"), indent + 2, pointer)
        yield command(step.command, indent + 2)
        if step.notes:
            yield Hanging(Text(step.notes, style="dim"), indent + 4)
        if step.undo:
            yield Hanging(
                Text(step.undo_label, style="dim") + Text(step.undo, style="cyan"), indent + 4
            )


def command(text: str, indent: int = BODY) -> Hanging:
    return Hanging(Text(text, style="cyan"), indent + 2, Text(" " * indent + "$ ", style="dim"))


# ---- The layout


def summary(view: View) -> Iterator:
    """The first lines: what needs doing, in numbers, and the key to the status words."""
    found = view.counts
    words = view.words
    yield Hanging(Text(f"{words.subject}: {count_words(found, words)}.", style="bold"), 0)
    yield legend((s for s, n in found.items() if n), words)


def heading(section: Section, unicode: bool | None = None) -> Heading:
    return Heading(section.title, count_labels(section.counts), unicode)


def is_full(item: Item, details: bool) -> bool:
    """Whether an item shows its explanation, or only its title."""
    return details or item.status in ("urgent", "fix", "unknown")


def spaced(blocks: Iterable[list]) -> Iterator:
    """Blocks with a blank line around any that take more than one line, so each stands apart."""
    previous_long = False
    for number, lines in enumerate(blocks):
        long = len(lines) > 1
        if number and (long or previous_long):
            yield Text()
        yield from lines
        previous_long = long


def items(chosen: list[Item], details: bool) -> Iterator:
    return spaced(list(render_item(item, is_full(item, details))) for item in chosen)


def body(view: View, details: bool = False, brief: bool = False, unicode: bool | None = None):
    """Each section: a blank line, its heading, and its items. --brief leaves out what's fine."""
    for section in view.sections:
        chosen = section.shown(include_ok=not brief)
        if not chosen:
            continue
        yield Text()
        yield heading(section, unicode)
        yield from items(chosen, details)


def fine_items(number: int, words: Words = WORDS) -> str:
    """Like "2 fine items", or "2 INFO items" where info findings are things seen."""
    kind = "fine" if words.fine == "ok" else STATUS[words.fine][0]
    return f"{number} {kind} {'item' if number == 1 else 'items'}"


def hidden(view: View, brief: bool) -> Iterator:
    """With --brief, how many fine items were left out, so nothing looks missing."""
    found = view.counts
    number = sum(found[status] for status in FINE)
    if brief and number:
        verb = "isn't" if number == 1 else "aren't"
        line = f"{fine_items(number, view.words)} {verb} shown. Leave out --brief to see them."
        yield Hanging(Text(line, style="dim"), 0)


def lessons(view: View, details: bool) -> list[str]:
    """Lessons for the items explained in full, each once, so a title alone doesn't add one."""
    found: dict[str, None] = {}
    for section in view.sections:
        for item in section.items:
            if is_full(item, details):
                found.update(dict.fromkeys(item.lessons))
    return list(found)


def footer(
    view: View, details: bool = False, brief: bool = False, first: Iterable[Text] = (), tip=""
) -> Iterator:
    """What to do next. `first` comes before the rest, and `tip` shows only without --details.

    Then come the lessons for what was explained, unless --brief.
    """
    for line in first:
        yield Hanging(line, 0)
    yield from hidden(view, brief)
    if tip and not details:
        yield Hanging(Text(tip, style="dim"), 0)
    if not brief:
        for lesson in lessons(view, details):
            yield Hanging(Text(f"Learn more: athena explain {lesson}", style="dim"), 0)


def renderables(
    view: View,
    details: bool = False,
    brief: bool = False,
    unicode: bool | None = None,
    tip: str = "",
) -> Iterator:
    """The whole report, for `Console.print`: summary, sections, then the footer."""
    yield from summary(view)
    yield from body(view, details, brief, unicode)
    yield Text()
    yield from footer(view, details, brief, tip=tip)


def plain_console(width: int = 80) -> Console:
    """A console that writes what a pipe would get: no colour, ASCII rules."""
    return Console(file=StringIO(), width=width, no_color=True, color_system=None, highlight=False)


def to_text(parts: Iterable, width: int = 80) -> str:
    """Renderables as plain text, as they'd be piped. For tests, and anything without colour."""
    console = plain_console(width)
    for part in parts:
        console.print(part)
    return console.file.getvalue()


def item_lines(item: Item, full: bool = True, width: int = 80) -> list[Text]:
    """One item as Text lines, still styled, for a caller that wants lines rather than output."""
    console = plain_console(width)
    lines: list[Text] = []
    for part in render_item(item, full):
        lines += part.__rich_console__(console, console.options)
    return lines
