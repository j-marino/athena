"""Printing findings on the command line, shared by the tools that read challenge files.

The default is a summary that fits on a screen or two: flags first, then what to do next, then
one line for everything else. `details=True` prints every explanation, command and link.
"""

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Annotated

import typer
from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from athena.contract import SCHEMA
from athena.core import flag_notes, ranking
from athena.core.disclaimer import DISCLAIMER
from athena.core.findings import Finding, command_is_available
from athena.core.learning import resources_for
from athena.core.sanitize import sanitize

MAX_FLAGS = 5
MAX_EXAMPLES = 4
MAX_LINES = 6
MAX_COMMAND = 160
MAX_LEARN = 2
DetailsOption = Annotated[
    bool,
    typer.Option("--details", help="Show every explanation, command and link, not the summary."),
]
_GUESS_PREFIX = "Could be "
_SENTENCE_END = re.compile(r"(?<=[.!?])\s")
# Plain ANSI colours, so they follow the terminal's own theme. Rich removes them when the output
# goes to a file or NO_COLOR is set.
_FLAG = "bold green"
_MAYBE_FLAG = "bold yellow"
_HEADING = "bold cyan"
_COMMAND = "cyan"
_NOTE = "dim"
_WARNING = "yellow"
_SECTIONS = (
    ("summary", "Overview", "magenta"),
    ("flag", "Possible flags", "green"),
    ("clue", "Clues", "cyan"),
    ("output", "What ran", "blue"),
    ("warning", "Limits", "yellow"),
    ("tip", "Ideas to try", "blue"),
)


def print_findings(
    console: Console,
    findings: Iterable[Finding],
    nothing: str = "Nothing stood out.",
    details: bool = False,
) -> None:
    findings = list(findings)
    if not findings:
        console.print(nothing, markup=False)
    elif details:
        _print_details(console, findings)
    else:
        _print_summary(console, findings)
    console.print()
    console.print(Text(DISCLAIMER, style=_NOTE))


_CLASSES = {
    "flag": "answer",
    "clue": "lead",
    "output": "output",
    "tip": "tip",
    "summary": "summary",
    "warning": "limit",
}
_SEVERITIES = {"flag": "high", "warning": "low", "clue": "low"}


def contract_finding(finding: Finding, tool: str = "") -> dict:
    """An older finding, in the same shape as every other report, so one reader handles all.

    Text is read from files or sites, so it's marked as data. Their commands are often scripts
    Athena hasn't checked, so they're never called safe to run.
    """
    digest = hashlib.sha256(
        f"{finding.path}\0{finding.kind}\0{finding.title}".encode()
    ).hexdigest()[:12]
    rule = finding.rule or f"{tool or 'athena'}.{finding.kind}"
    return {
        "id": f"{rule}:{digest}",
        "rule": rule,
        # Only a finding without a permanent rule id is marked, as the schema says.
        **({} if finding.rule else {"rule_stability": "provisional"}),
        "domain": tool,
        "kind": finding.kind,
        "class": _CLASSES[finding.kind],
        "severity": _SEVERITIES.get(finding.kind, "info"),
        "confidence": "possible",
        "category": finding.category,
        "path": sanitize(finding.path),
        "title": sanitize(finding.title),
        "detail": sanitize(finding.detail),
        "files": list(finding.files),
        "actions": [
            {"script": sanitize(command), "effect": "unknown", "safe_to_run": False}
            for command in finding.commands
        ],
        "resources": [item.url for item in resources_for(finding)],
        "contains_external_text": True,
    }


def print_json(
    console: Console, findings: Iterable[Finding], tool: str = "", command: str = ""
) -> None:
    report = {
        "schema": SCHEMA,
        "athena": {"generated_by": "rules"},
        "command": {"tool": tool, "name": command},
        "status": "ok",
        "findings": [contract_finding(finding, tool) for finding in findings],
    }
    console.file.write(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def _print_summary(console: Console, findings: list[Finding]) -> None:
    plan = ranking.current().plan(findings)
    guide_only = [f for f in findings if f.kind == "summary" and f.title == ranking.TITLE]
    rest = [f for f in findings if f not in guide_only]
    guesses = [f for f in rest if f.kind == "summary" and f.title.startswith(_GUESS_PREFIX)]
    console.print(Text(_counts(rest, plan), style="bold"))
    if guesses:
        kinds = " or ".join(sanitize(f.title.removeprefix(_GUESS_PREFIX)) for f in guesses)
        console.print(Text(f"It could be {kinds}. This is a guess from the files.", style=_NOTE))
    _print_flags(console, plan, rest)
    _print_steps(console, plan.steps)
    _print_others(console, rest, plan)
    _print_learn(console, plan.steps or rest)
    console.print()
    console.print(
        Text("This is a summary. Add --details for every explanation and command.", style=_NOTE)
    )


def _counts(findings: list[Finding], plan: ranking.Plan) -> str:
    def count(number: int, one: str, many: str) -> str:
        return f"{number} {one if number == 1 else many}"

    clues = sum(f.kind == "clue" for f in findings)
    tips = sum(f.kind == "tip" for f in findings)
    parts = [count(len(plan.flags), "possible flag", "possible flags")]
    if plan.examples:
        parts.append(count(len(plan.examples), "example flag", "example flags"))
    parts += [count(clues, "clue", "clues"), count(tips, "idea", "ideas")]
    return "Found " + ", ".join(parts) + "."


def _print_flags(console: Console, plan: ranking.Plan, findings: list[Finding]) -> None:
    if not plan.flags and not plan.examples:
        return
    _heading(console, "Flags", "green")
    if plan.flag_format:
        source = sanitize(plan.format_source)
        _note(console, f"The flag format is {sanitize(plan.flag_format)}{{...}}, from {source}.")
        _note(console, "Wrong format? Change it with --flag-prefix PREFIX.")
    wanted = f"{plan.flag_format}{{"
    fitting = [f for f in plan.flags if not plan.flag_format or f.title.startswith(wanted)]
    for flag in fitting[:MAX_FLAGS]:
        _exact(console, sanitize(flag.title), 2, _FLAG)
        where = f"{flag.path}: " if flag.path else ""
        _note(console, f"{where}{ranking.current().route(flag, findings)}", 4)
    if len(fitting) > MAX_FLAGS:
        _note(console, f"And {len(fitting) - MAX_FLAGS} more. Add --details to see them.")
    _print_flag_list(console, "Not in that format", [f for f in plan.flags if f not in fitting])
    _print_flag_list(console, "Probably just examples, not real flags", plan.examples)
    if plan.flags:
        _note(console, "Check a flag before you submit it.")


def _print_flag_list(console: Console, label: str, flags: list[Finding]) -> None:
    """Weaker candidates on one line, each once, however many files they turned up in."""
    names = list(dict.fromkeys(sanitize(flag.title) for flag in flags))
    if names:
        more = len(names) - MAX_EXAMPLES
        extra = f"  and {more} more" if more > 0 else ""
        _note(console, f"{label}: {'  '.join(names[:MAX_EXAMPLES])}{extra}")


def _print_steps(console: Console, steps: list[Finding]) -> None:
    if not steps:
        return
    _heading(console, "Start here", "cyan")
    explained: set = set()
    for number, finding in enumerate(steps, 1):
        title = Text(sanitize(finding.title), style="bold")
        if finding.path:
            title.append(f"  {sanitize(finding.path)}", style=f"not bold {_NOTE}")
        _hanging(console, f"  {number}. ", title)
        gist = _gist(finding)
        if gist:
            _note(console, gist, 5)
        command = sanitize(finding.commands[0]) if finding.commands else ""
        if command and "\n" not in command and len(command) <= MAX_COMMAND:
            _exact(console, f"$ {command}", 5, _COMMAND)
            flags = flag_notes.short_line(command, explained) if flag_notes.enabled() else ""
            if flags:
                _note(console, flags, 7)


def _print_others(console: Console, findings: list[Finding], plan: ranking.Plan) -> None:
    """Everything not already shown, one line each, with similar clues merged into one."""
    clues = [f for f in findings if f.kind == "clue" and f not in plan.steps]
    _bullets(console, "Other clues", "blue", _merged(clues))
    tips = [
        f
        for f in findings
        if f.kind == "tip" and f not in plan.steps and "Using the flag format" not in f.title
    ]
    _bullets(console, "Ideas", "blue", _same_title_once(tips))
    warnings = [f for f in findings if f.kind == "warning"]
    _bullets(console, "Limits", "yellow", [_one_line(f) for f in warnings], _WARNING)
    ran = sorted({sanitize(f.title) for f in findings if f.kind == "output"})
    saved = [path for f in findings for path in f.files]
    if ran or saved:
        _heading(console, "Tools Athena ran", "blue")
        if ran:
            _note(console, f"{', '.join(ran)}. Add --details to read their output.")
        for line in _saved_lines(saved):
            _exact(console, line, 2, "green")


def _saved_lines(saved: list[str]) -> list[str]:
    """One line per folder, since a recipe can save many files that are looked at together."""
    folders: dict[str, list[str]] = {}
    for path in saved:
        folder, _, _name = path.rpartition("/")
        folders.setdefault(folder, []).append(path)
    lines = []
    for folder, paths in folders.items():
        if len(paths) == 1:
            lines.append(f"Saved: {sanitize(paths[0])}")
        else:
            lines.append(f"Saved {len(paths)} files in {sanitize(folder)}")
    return lines


def _merged(clues: list[Finding]) -> list[str]:
    groups: dict[str, list[Finding]] = {}
    for clue in clues:
        groups.setdefault(ranking.current().family(clue.title), []).append(clue)
    lines = []
    for name, group in groups.items():
        if len(group) == 1:
            lines.append(_one_line(group[0]))
        elif name == ranking.HINT_PREFIX:
            topics = "; ".join(
                sanitize(f.title.removeprefix(name).strip().removeprefix("at ")) for f in group
            )
            lines.append(f"The description also hints at: {topics}")
        else:
            lines.append(f"{sanitize(name)}: {len(group)} more")
    return lines


def _same_title_once(findings: list[Finding]) -> list[str]:
    """The same advice on several files is one line, naming the files."""
    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(finding.title, []).append(finding)
    lines = []
    for title, group in groups.items():
        paths = ", ".join(dict.fromkeys(f.path for f in group if f.path))
        where = f" ({paths})" if paths else ""
        gist = _gist(group[0])
        lines.append(f"{title}{where}" + (f": {gist}" if gist else ""))
    return lines


def _one_line(finding: Finding) -> str:
    where = f" ({finding.path})" if finding.path else ""
    gist = _gist(finding)
    return f"{finding.title}{where}" + (f": {gist}" if gist else "")


def _bullets(console: Console, title: str, colour: str, lines: list[str], style: str = "") -> None:
    if not lines:
        return
    _heading(console, title, colour)
    for line in lines[:MAX_LINES]:
        _hanging(console, "  - ", Text(sanitize(line), style=style))
    if len(lines) > MAX_LINES:
        _note(console, f"And {len(lines) - MAX_LINES} more. Add --details to see them.")


def _print_learn(console: Console, findings: list[Finding]) -> None:
    seen: dict[str, str] = {}
    for finding in findings:
        for item in resources_for(finding):
            seen.setdefault(item.url, f"{item.title}: {item.url}")
    if seen:
        _heading(console, "Learn more", "blue")
        for line in list(seen.values())[:MAX_LEARN]:
            _exact(console, line, 2, "")


def _print_details(console: Console, findings: list[Finding]) -> None:
    learned: set[str] = set()
    explained: set = set()
    for kind, title, colour in _SECTIONS:
        group = [f for f in findings if f.kind == kind]
        if not group:
            continue
        _heading(console, title, colour)
        for finding in group:
            _print_finding(console, finding, colour, learned, explained)


def _print_finding(
    console: Console, finding: Finding, colour: str, learned: set[str], explained: set
) -> None:
    line = Text(sanitize(finding.title), style=f"bold {colour}")
    if finding.path:
        line.append(f"  {sanitize(finding.path)}", style=f"not bold {_NOTE}")
    console.print(Padding(line, (1, 0, 0, 2), expand=False))
    if finding.detail:
        console.print(Padding(Text(sanitize(finding.detail)), (0, 0, 0, 4), expand=False))
    for command in finding.commands:
        missing = "" if command_is_available(command) else "  (not installed)"
        first, *others = sanitize(command).splitlines() or [""]
        _exact(console, f"$ {first}{missing}", 4, _COMMAND)
        for extra in others:
            _exact(console, f"  {extra}", 4, _COMMAND)
        flags = flag_notes.short_line(command, explained) if flag_notes.enabled() else ""
        if flags:
            _note(console, flags, 6)
    for path in finding.files[:10]:
        _exact(console, f"Saved: {sanitize(path)}", 4, "green")
    # The same few links apply to many findings, so each is only shown the first time.
    for item in resources_for(finding):
        if item.url not in learned:
            learned.add(item.url)
            _exact(console, f"Learn: {item.title} ({item.site}) {item.url}", 4, _NOTE)


def _gist(finding: Finding) -> str:
    """The first sentence of a finding's explanation, skipping any data shown before it.

    A detail often starts with evidence, like a quote from the README or a git log. The advice
    worth a line in the summary is the first line after that which reads as a sentence.
    """
    if finding.kind == "output":
        return ""
    for line in sanitize(finding.detail).splitlines():
        line = line.strip()
        if (
            line[:1].isupper()
            and line[-1] in ".!?:"
            and " " in line
            and not line.startswith("From ")
            and line[:30] not in finding.title
        ):
            return _SENTENCE_END.split(line, maxsplit=1)[0]
    return ""


def _heading(console: Console, title: str, colour: str) -> None:
    console.print()
    console.rule(Text(title, style=f"bold {colour}"), style=colour, align="left")


def _note(console: Console, text: str, indent: int = 2) -> None:
    console.print(Padding(Text(sanitize(text), style=_NOTE), (0, 0, 0, indent), expand=False))


def _hanging(console: Console, marker: str, text: Text) -> None:
    """A numbered or bulleted line, whose wrapped lines stay aligned under its text."""
    grid = Table.grid(expand=False)
    grid.add_column(width=len(marker), no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row(marker, text)
    console.print(grid)


def _exact(console: Console, text: str, indent: int, style: str) -> None:
    """Something to copy, like a flag or command. The terminal wraps it, so no breaks are added."""
    console.print(Text(" " * indent + text, style=style), soft_wrap=True)
