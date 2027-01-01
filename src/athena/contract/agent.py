"""`athena.agent/1`: the short, line-based form of a report, for an AI agent to read.

It keeps three things apart. Lines Athena wrote come first. Text that something else chose, like a
unit name or a log line, sits in a marked `data (untrusted):` table and is referred to as {d1}. What
wasn't checked comes last, and stays even when the output has to be cut to fit.

Stdlib only, like the rest of the contract.
"""

import json
import re
import shlex
import unicodedata
from collections.abc import Collection, Iterable, Mapping, Sequence
from functools import partial
from typing import Any

from . import SEVERITY_ORDER, Action, Check, Evidence, Finding, Report

FORMAT = "athena.agent/1"
DETAIL_CAPS = {"brief": 1200, "normal": 4000, "full": 32768}
FEW_FACTS = 8
FACT_CHARS = 320
_MORE_FACTS = "info: {} (--detail normal lists them)"
_DETAIL_CHARS = {"brief": 0, "normal": 240, "full": 4000}

# Terminal escapes, removed whole: CSI, OSC, DCS and friends, two-character ones and 8-bit CSI.
_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"
    r"|\x1b[ -/]*[0-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
# Invisible "variation selectors" can carry hidden text, though Unicode calls them marks.
_SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_HIDDEN = {"Cc", "Cf", "Co", "Cn", "Cs"}
_SPACES = re.compile(r"[^\S\n]+")
_BLANK_LINES = re.compile(r"\n\s*\n+")
_REPEATS = re.compile(r"([^\w\s])\1{7,}")
_SAFE_ARG = re.compile(r"[A-Za-z0-9_./:@+=-]{1,200}")


def agent_clean(text: str, limit: int = 240) -> str:
    """Remove everything invisible or terminal-controlling, then cut to `limit` characters."""
    text = str(text)[: max(limit, 0) * 8 + 4096].replace("\r\n", "\n").replace("\r", "\n")
    text = _SELECTORS.sub("", _ANSI.sub("", text))
    text = "".join(
        char for char in text if char in "\n\t" or unicodedata.category(char) not in _HIDDEN
    )
    text = _REPEATS.sub(lambda m: m.group(1) * 3, _SPACES.sub(" ", text))
    text = _BLANK_LINES.sub("\n", text).strip()
    if len(text) > limit:
        text = text[: max(limit - 1, 0)].rstrip() + "…"
    return text


def _line(text: Any, limit: int = 240) -> str:
    """Cleaned and on one line, so no value can start a line of its own."""
    return " ".join(agent_clean(str(text), limit).split())


def _size(text: str) -> int:
    return len(text.encode("utf-8"))


def format_preflight_empty() -> str:
    return f"{FORMAT} lib preflight hits=0\n"


class _Data:
    """The table of untrusted values, shared so a repeated value keeps one number."""

    def __init__(self, shown: Sequence[str] = ()) -> None:
        self.shown = len(shown)
        self.values = list(shown)

    def ref(self, value: str, limit: int = 240) -> str:
        cleaned = _line(value, limit)
        if cleaned not in self.values:
            self.values.append(cleaned)
        return f"{{d{self.values.index(cleaned) + 1}}}"

    def new(self) -> list[str]:
        return self.values[self.shown :]


def _command(
    argv: Sequence[str],
    external: bool,
    safe_commands: Collection[tuple[str, ...]],
    data: _Data,
) -> str:
    """The command quoted for a shell, or a note that it was held back."""
    argv = tuple(argv)
    checked = ()
    if external and argv not in safe_commands:
        # Arguments that match the start of an allowlisted command are Athena's own words.
        head = 0
        for safe in safe_commands:
            same = 0
            while same < min(len(safe), len(argv)) and safe[same] == argv[same]:
                same += 1
            head = max(head, same)
        checked = tuple(arg for arg in argv[head:] if not _SAFE_ARG.fullmatch(arg))
    # Hidden characters are never passed on, whoever wrote the command.
    checked += tuple(arg for arg in argv if _line(arg, len(arg) + 1) != " ".join(arg.split()))
    if checked:
        return f"(withheld: unusual characters in {data.ref(checked[0])})"
    return shlex.join(argv)


def _authority(action: Action, safe_commands: Collection[tuple[str, ...]]) -> str:
    argv = tuple(action.argv)
    if argv in safe_commands and not action.needs_root and not action.needs_network:
        return "[safe-read]"
    if action.needs_root or (argv and argv[0] == "sudo"):
        return "[person, root]"
    return "[person]"


def _external(evidence: Iterable[Evidence]) -> list[Evidence]:
    return [item for item in evidence if item.trust == "external"]


def _hide(text: str, finding: Finding, data: _Data, limit: int) -> str:
    """`text` on one line, with any external value in it swapped for its place in the table."""
    text = _line(text, limit * 2)
    values = (
        _line(item.text or str(item.value or ""), 240) for item in _external(finding.evidence)
    )
    # Longest first, or a short value inside a longer one would stop the longer one matching.
    for value in sorted(values, key=len, reverse=True):
        if len(value) >= 3 and value in text:
            text = text.replace(value, data.ref(value))
    return _line(text, limit)


def _count(finding: Finding) -> float:
    for item in finding.evidence:
        if item.name == "count" and isinstance(item.value, int | float):
            return item.value
    return 0


def _finding_block(
    finding: Finding,
    detail: str,
    safe_commands: Collection[tuple[str, ...]],
    shown: Sequence[str],
    drill: bool = False,
) -> tuple[list[str], list[str]]:
    data = _Data(shown)
    external = finding.contains_external_text
    external_items = _external(finding.evidence)
    # It holds outside text but doesn't say which part, so all of it is data.
    unmarked = external and not external_items

    def said_by_athena(text: str, limit: int) -> str:
        return data.ref(text, limit) if unmarked else _hide(text, finding, data, limit)

    lines = [f"[{finding.severity}] {_line(finding.id, 120)} {said_by_athena(finding.title, 200)}"]
    chars = _DETAIL_CHARS["full" if drill else detail]
    if chars and finding.detail:
        lines.append(f"  {said_by_athena(finding.detail, chars)}")
    if drill:
        lines.append(f"  confidence: {finding.confidence}. {_line(finding.confidence_basis, 300)}")
    if not drill and detail != "full":
        external_items = external_items[:2]
    refs = []
    for item in external_items:
        ref = data.ref(item.text or str(item.value or item.name))
        if drill:
            lines.append(f"  evidence {_line(item.source, 40)} {_line(item.name, 60)}: {ref}")
        else:
            refs.append(ref)
    said = " ".join(lines)
    unsaid = [ref for ref in dict.fromkeys(refs) if ref not in said]
    if unsaid:
        lines.append(f"  saw: {' '.join(unsaid)}")
    for item in finding.evidence:
        if drill and item.trust != "external":
            value = item.value if item.value is not None else item.text
            lines.append(
                f"  evidence {_line(item.source, 40)} {_line(item.name, 60)}="
                f"{_line(value, 400)}{_line(item.unit, 20)}"
            )
    actions = finding.actions if drill or detail != "brief" else finding.actions[:1]
    for action in actions:
        tag = _authority(action, safe_commands)
        command = _command(action.argv, external, safe_commands, data)
        title = f"  # {said_by_athena(action.title, 120)}" if drill else ""
        lines.append(f"  try {tag}: {command}{title}")
        if action.undo and (drill or detail == "full"):
            undo = _command(action.undo, external, safe_commands, data)
            lines.append(f"    undo: {undo}")
    return lines, data.new()


def _fact_block(finding: Finding, limit: int, shown: Sequence[str]) -> tuple[list[str], list[str]]:
    """Something that's simply so, like the list of open ports: what it is, and nothing to do."""
    data = _Data(shown)
    unmarked = finding.contains_external_text and not _external(finding.evidence)

    def said(text: str, chars: int) -> str:
        return data.ref(text, chars) if unmarked else _hide(text, finding, data, chars)

    lines = [f"[info] {_line(finding.rule or finding.id, 100)} {said(finding.title, 200)}"]
    if limit and finding.detail:
        lines.append(f"  {said(finding.detail, limit)}")
    return lines, data.new()


def _avoid(dead_ends: Sequence[Mapping[str, Any]]) -> list[str]:
    return [
        f"avoid [{_line(end.get('id', '?'), 60)}]: {_line(end.get('title', ''), 120)} — "
        f"{_line(end.get('avoid', ''), 240)}"
        for end in dead_ends
    ]


def _not_checked(checks: Iterable[Check], limit: int) -> str:
    missed = [
        f"{_line(check.id, 80)}={_line(check.reason or check.status, 60)}"
        for check in sorted(checks, key=lambda c: c.id)
        if check.status != "ran"
    ]
    if not missed:
        return ""
    line = "not checked: " + ", ".join(missed)
    shown = len(missed)
    while _size(line) > limit and shown:
        shown -= 1
        listed = ", ".join(missed[:shown])
        line = f"not checked: {listed}{', ' if listed else ''}+{len(missed) - shown} more"
    return line


def _cut(text: str, cap: int) -> str:
    return text.encode("utf-8")[: max(cap, 0)].decode("utf-8", "ignore")


def _fit(
    header: str,
    blocks: Sequence[tuple[Sequence[str], Any]],
    bottom: list[str],
    cap: int,
    more: str,
    omitted: int = 0,
) -> str:
    """Header, then as many whole blocks as fit, then the data table and the bottom lines.

    Each block is (lines, None), or ((), a function) making its lines and new data values from
    the values already in the table. Room for the bottom is set aside first, so cutting never
    loses it.
    """
    tail = [*bottom, more.format(len(blocks) + omitted)]
    room = cap - _size("\n".join([header, "data (untrusted):", *tail])) - 2
    top: list[str] = []
    table: list[str] = []
    dropped = 0
    for block, make in blocks:
        lines, values = make(table) if make else (block, [])
        data = [f"{{d{len(table) + n + 1}}}={value}" for n, value in enumerate(values)]
        cost = sum(_size(line) + 1 for line in (*lines, *data))
        if dropped or cost > room:
            dropped += 1
            continue
        room -= cost
        top += lines
        table += values
    out = [header, *top]
    if table:
        out.append("data (untrusted):")
        out += [f"{{d{n + 1}}}={value}" for n, value in enumerate(table)]
    out += bottom
    if dropped + omitted:
        out.append(more.format(dropped + omitted))
    text = "\n".join(out) + "\n"
    if _size(text) > cap:
        # A cap too small even for the fixed lines: keep the end, which says what's missing.
        end = "\n".join([*bottom, more.format(len(blocks) + omitted)]) + "\n"
        text = _cut(header + "\n", cap - _size(end)) + end
        text = _cut(text, cap)
    return text


def _matches(finding: Finding, wanted: str) -> bool:
    return finding.id.startswith(wanted) or finding.rule == wanted


def format_report(
    report: Report,
    *,
    detail: str = "normal",
    max_bytes: int | None = None,
    finding_id: str | None = None,
    safe_commands: Collection[tuple[str, ...]] = (),
    dead_ends: Sequence[Mapping[str, Any]] = (),
) -> str:
    """A report as `athena.agent/1` lines. Nothing is cached: `finding_id` just filters."""
    detail = detail if detail in DETAIL_CAPS else "normal"
    cap = max_bytes or DETAIL_CAPS["full" if finding_id else detail]
    header = f"{FORMAT} {_line(report.tool, 40)} {_line(report.command, 60)} status={report.status}"
    not_checked = _not_checked(report.checks, cap // 2)
    bottom = [not_checked] if not_checked else []
    # Worst first, then what happened most, for findings that count something.
    findings = sorted(
        report.ordered_findings(), key=lambda f: (SEVERITY_ORDER[f.severity], -_count(f))
    )
    blocks: list[tuple[Sequence[str], Any]] = []

    def block(finding: Finding, drill: bool):
        return lambda shown: _finding_block(finding, detail, safe_commands, shown, drill)

    for error in report.errors:
        blocks.append(([f"error: {_line(error, 300)}"], None))
    for line in _avoid(dead_ends):
        blocks.append(([line], None))
    if finding_id:
        chosen = [f for f in findings if _matches(f, finding_id)]
        if not chosen:
            blocks.append(([f"no finding matches: {_line(finding_id, 100)}"], None))
        blocks += [((), block(finding, True)) for finding in chosen]
    else:
        facts = [finding for finding in findings if finding.severity == "info"]
        shorten = detail != "full"
        for finding in findings:
            if finding.severity != "info" or not shorten:
                blocks.append(((), block(finding, False)))
        if facts and detail == "brief":
            blocks.append(([_MORE_FACTS.format(len(facts))], None))
        elif shorten:
            # With only a few, they're the answer, so each says more than its title.
            limit = FACT_CHARS if len(facts) <= FEW_FACTS else 0
            blocks += [((), partial(_fact_block, finding, limit)) for finding in facts]
    return _fit(header, blocks, bottom, cap, "more: +{} omitted (--finding <ID> or --detail full)")


def _clean_value(value: Any) -> Any:
    if isinstance(value, str):
        return _line(value, 300)
    if isinstance(value, Mapping):
        return {_line(key, 80): _clean_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_clean_value(item) for item in value]
    if value is None or isinstance(value, bool | int | float):
        return value
    return _line(value, 300)


MAX_COLUMNS = 16
ONE_LINE = 200  # A value longer than this is spread over lines, so a cut loses only its end.


def _rows(value: Any) -> list[str]:
    """Any value as lines. Like items become a table: their keys once, then tabs between values.

    Every line is cleaned, so none holds a tab or a line break that came from outside.
    """
    if isinstance(value, str) and ("\n" in value.strip() or len(value) > ONE_LINE):
        lines = agent_clean(value, DETAIL_CAPS["full"]).splitlines()
        return [_line(line, 2000) for line in lines if line.strip()]
    if isinstance(value, Mapping):
        return [row for key, item in value.items() for row in _named_rows(_line(key, 80), item)]
    if isinstance(value, list | tuple | set | frozenset):
        items = list(value)
        return _table(items) or [row for item in items for row in _item_rows(item)]
    return [_compact(_clean_value(value))]


def _table(items: list) -> list[str]:
    """Like items as a table, or nothing if they don't fit one."""
    if len(items) < 2 or not all(isinstance(item, Mapping) for item in items):
        return []
    keys = list(dict.fromkeys(key for item in items for key in item))
    values = [[_clean_value(item.get(key)) for key in keys] for item in items]
    cells = [["" if value is None else _compact(value) for value in row] for row in values]
    nested = any(
        isinstance(value, dict | list) and len(cell) > ONE_LINE
        for row, line in zip(values, cells, strict=True)
        for value, cell in zip(row, line, strict=True)
    )
    if nested or not 0 < len(keys) <= MAX_COLUMNS:
        return []
    return ["\t".join(row) for row in ([_line(key, 80) for key in keys], *cells)]


def _short(value: Any) -> str:
    """The value on one line, or nothing if it's too long for that."""
    if isinstance(value, str) and "\n" in value.strip():
        return ""
    line = _compact(_clean_value(value))
    return line if len(line) <= ONE_LINE else ""


def _item_rows(value: Any) -> list[str]:
    if line := _short(value):
        return [line]
    first, *rest = _rows(value) or [""]
    return [f"* {first}", *(f"  {row}" for row in rest)]


def _named_rows(key: str, value: Any) -> list[str]:
    """A named value: on one line if it's short, or below its name."""
    table = _table(list(value)) if isinstance(value, list | tuple) else []
    line = _short(value)
    if not table and (line or not value):
        return [f"{key}: {line}"]
    return [f"{key}:", *(f"  {row}" for row in table or _rows(value))]


def _compact(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def format_data(
    tool: str,
    command: str,
    data: Any,
    *,
    detail: str = "normal",
    max_bytes: int | None = None,
) -> str:
    """A listing, one row per line. Its values may come from anywhere, so all are marked as data."""
    cap = max_bytes or DETAIL_CAPS.get(detail, DETAIL_CAPS["normal"])
    header = f"{FORMAT} {_line(f'{tool} {command}', 100)} status=ok\ndata (untrusted):"
    rows = _rows(data)
    blocks = [([f"- {row}"], None) for row in rows] or [(["- none"], None)]
    return _fit(header, blocks, [], cap, "more: +{} omitted (--detail full)")


def format_findings_legacy(
    tool: str,
    command: str,
    findings: Iterable[Mapping[str, Any]],
    *,
    detail: str = "normal",
    max_bytes: int | None = None,
    finding_id: str | None = None,
    dead_ends: Sequence[Mapping[str, Any]] = (),
) -> str:
    """File-analysis findings, as `contract_finding` makes them. All their text is external.

    Their commands are scripts Athena hasn't checked, so none is ever called safe to read.
    """
    detail = detail if detail in DETAIL_CAPS else "normal"
    cap = max_bytes or DETAIL_CAPS["full" if finding_id else detail]
    header = f"{FORMAT} {_line(tool, 40)} {_line(command, 60)} status=ok"
    ordered = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 3), f.get("kind") != "flag"),
    )

    def block(finding: Mapping[str, Any], drill: bool):
        def make(shown: Sequence[str]):
            data = _Data(shown)
            name = f"{finding.get('path')}: " if finding.get("path") else ""
            severity = finding.get("severity")
            severity = severity if severity in SEVERITY_ORDER else "info"
            lines = [
                f"[{severity}] {_line(finding.get('id', '?'), 120)} "
                f"{_line(finding.get('kind', ''), 20)} "
                f"{data.ref(name + str(finding.get('title', '')), 300)}"
            ]
            chars = _DETAIL_CHARS["full" if drill else detail]
            if chars and finding.get("detail"):
                lines.append(f"  {data.ref(str(finding['detail']), chars)}")
            actions = finding.get("actions") or []
            for action in actions if drill or detail == "full" else actions[:1]:
                script = str(action.get("script", ""))
                try:
                    argv = shlex.split(script)
                except ValueError:
                    argv = []
                if argv and all(_SAFE_ARG.fullmatch(arg) for arg in argv):
                    lines.append(f"  try [person]: {shlex.join(argv)}")
                else:
                    ref = data.ref(script, 400)
                    lines.append(f"  try: (withheld: unusual characters in {ref})")
            return lines, data.new()

        return make

    def title(finding: Mapping[str, Any], shown: Sequence[str]):
        data = _Data(shown)
        said = data.ref(str(finding.get("title", "")), 160)
        return [f"[info] {_line(finding.get('id', '?'), 120)} {said}"], data.new()

    blocks: list[tuple[Sequence[str], Any]] = [([line], None) for line in _avoid(dead_ends)]
    if finding_id:
        chosen = [
            f
            for f in ordered
            if str(f.get("id", "")).startswith(finding_id) or f.get("rule") == finding_id
        ]
        if not chosen:
            blocks.append(([f"no finding matches: {_line(finding_id, 100)}"], None))
        blocks += [((), block(finding, True)) for finding in chosen]
    else:
        facts = [finding for finding in ordered if finding.get("severity") == "info"]
        for finding in ordered:
            # "info" here includes output and tips, which only --detail full spells out.
            if finding.get("severity") != "info" or detail == "full":
                blocks.append(((), block(finding, False)))
            elif detail == "normal":
                blocks.append(((), partial(title, finding)))
        if facts and detail == "brief":
            blocks.append(([_MORE_FACTS.format(len(facts))], None))
    return _fit(header, blocks, [], cap, "more: +{} omitted (--finding <ID> or --detail full)")
