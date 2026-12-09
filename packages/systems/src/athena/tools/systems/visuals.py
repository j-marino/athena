"""Pictures of what a program is doing, drawn as plain text with box characters.

Each picture is a list of steps you move through at your own pace. They're written as data in a
level, or printed by a real program (kind "trace"), and drawn the same way. They use no colour, so
they read the same in black and white, and they fit in 80 columns. All of them come out as plain
strings: the caller shows them with Text(...) or markup=False, so square brackets are safe.

Four kinds of picture:
- memory: stack and heap boxes, with arrows for who points at what
- lifetimes: the code, with a bar beside it for how long each value or borrow lasts
- threads: what each thread is doing over time, in a table that grows
- art: a hand-drawn diagram for each step, for things like the bytes of a file
A "trace" is a memory picture whose steps come from running a small program.
"""

import json
import textwrap
from dataclasses import dataclass

from rich.cells import cell_len

from athena.core.sanitize import sanitize

WIDTH = 80
KINDS = ("memory", "lifetimes", "threads", "art", "trace")
MAX_TRACE_STEPS = 60
MAX_TRACE_TEXT = 400

_UP, _DOWN, _LEFT, _RIGHT = 1, 2, 4, 8
_GLYPHS = {
    _UP: "│",
    _DOWN: "│",
    _UP | _DOWN: "│",
    _LEFT: "─",
    _RIGHT: "─",
    _LEFT | _RIGHT: "─",
    _DOWN | _RIGHT: "┌",
    _DOWN | _LEFT: "┐",
    _UP | _RIGHT: "└",
    _UP | _LEFT: "┘",
    _UP | _DOWN | _RIGHT: "├",
    _UP | _DOWN | _LEFT: "┤",
    _LEFT | _RIGHT | _DOWN: "┬",
    _LEFT | _RIGHT | _UP: "┴",
    _UP | _DOWN | _LEFT | _RIGHT: "┼",
}
# Where the columns of a memory picture go. The gaps are lanes for arrows.
_STACK_LEFT, _STACK_RIGHT = 4, 33
_HEAP_LEFT, _HEAP_RIGHT = 42, 71
_INNER = _STACK_RIGHT - _STACK_LEFT - 3
_MIDDLE_LANES = (35, 37, 39)
_LEFT_LANES = (1, 2)
_RIGHT_LANES = (73, 75, 77)

# How each kind of bar is drawn in a lifetimes picture: its start, middle and end.
_BARS = {"own": "╥║╨", "shared": "┬│┴", "mut": "┳┃┻"}
_BAR_LEGEND = {"own": "║ owner", "shared": "│ shared borrow &", "mut": "┃ mutable borrow &mut"}


class VisualError(Exception):
    """A picture's data can't be used."""


@dataclass(frozen=True)
class Visual:
    title: str
    kind: str
    steps: tuple[dict, ...] = ()
    source: str = ""
    bars: tuple[dict, ...] = ()
    lanes: tuple[str, ...] = ()
    program: str = ""
    # Said when the steps come from a real run, so nobody takes it for a drawing.
    about: str = ""


def parse(data: dict) -> Visual:
    kind = data.get("kind")
    if kind not in KINDS:
        raise VisualError(f"A picture's kind must be one of {', '.join(KINDS)}.")
    title = data.get("title")
    if not isinstance(title, str) or not title:
        raise VisualError("A picture needs a title.")
    steps = data.get("steps", [])
    if not isinstance(steps, list) or (kind != "trace" and not steps):
        raise VisualError(f"The picture '{title}' needs at least one step.")
    if kind == "trace" and not isinstance(data.get("program"), str):
        raise VisualError(f"The trace '{title}' needs a program.")
    return Visual(
        title=title,
        kind=kind,
        steps=tuple(steps),
        source=str(data.get("source", "")).strip("\n"),
        bars=tuple(data.get("bars", [])),
        lanes=tuple(str(item) for item in data.get("lanes", [])),
        program=str(data.get("program", "")),
        about=str(data.get("about", "")),
    )


class _Canvas:
    """Lines that join up by themselves, and text on top of them."""

    def __init__(self, width: int, height: int) -> None:
        self.bits = [[0] * width for _ in range(height)]
        self.text: dict[tuple[int, int], str] = {}

    def horizontal(self, y: int, x1: int, x2: int) -> None:
        low, high = sorted((x1, x2))
        for x in range(low, high + 1):
            if x > low:
                self.bits[y][x] |= _LEFT
            if x < high:
                self.bits[y][x] |= _RIGHT

    def vertical(self, x: int, y1: int, y2: int) -> None:
        low, high = sorted((y1, y2))
        for y in range(low, high + 1):
            if y > low:
                self.bits[y][x] |= _UP
            if y < high:
                self.bits[y][x] |= _DOWN

    def box(self, left: int, top: int, right: int, bottom: int) -> None:
        self.horizontal(top, left, right)
        self.horizontal(bottom, left, right)
        self.vertical(left, top, bottom)
        self.vertical(right, top, bottom)

    def put(self, x: int, y: int, text: str) -> None:
        for offset, char in enumerate(text):
            self.text[(x + offset, y)] = char

    def lines(self) -> list[str]:
        found = []
        for y, row in enumerate(self.bits):
            cells = [self.text.get((x, y)) or _GLYPHS.get(bits, " ") for x, bits in enumerate(row)]
            found.append("".join(cells).rstrip())
        return found


def _wrap(text: str, width: int = WIDTH - 2) -> list[str]:
    found: list[str] = []
    for paragraph in text.strip().split("\n"):
        found += textwrap.wrap(paragraph, width, break_long_words=True) or [""]
    return found


def _source_lines(source: str, current: int | None) -> list[str]:
    found = []
    for number, line in enumerate(source.split("\n"), 1):
        marker = "▶" if number == current else " "
        found.append(f"{marker} {number:>2} │ {line}".rstrip())
    return found


def _heap_lines(block: dict) -> list[str]:
    """What a heap block says inside its box."""
    lines = []
    if block.get("label"):
        lines.append(str(block["label"]))
    if "cells" in block:
        cells = [str(cell) for cell in block["cells"]]
        row = ""
        for cell in cells:
            piece = f"{cell}│"
            if len(row) + len(piece) > _INNER:
                lines.append(row.rstrip("│"))
                row = ""
            row += piece
        lines.append(row.rstrip("│"))
    if block.get("text"):
        lines += str(block["text"]).split("\n")
    if block.get("freed"):
        lines.append("(freed)")
    lines = lines or [""]
    if block.get("to") and len(lines) == 1:
        lines.append("")
    return lines


def _memory(step: dict) -> list[str]:
    stack = list(step.get("stack", []))
    heap = list(step.get("heap", []))
    if not stack and not heap:
        return []
    rows: list[tuple[str, dict]] = []
    last_frame = None
    for slot in stack:
        if slot.get("frame") and slot["frame"] != last_frame:
            rows.append(("frame", slot))
            last_frame = slot["frame"]
        rows.append(("slot", slot))
    height = 2 + len(rows) + 1
    places: dict[str, tuple[int, int]] = {}
    layouts: list[tuple[dict, list[str], int]] = []
    y = 1
    for block in heap:
        lines = _heap_lines(block)
        layouts.append((block, lines, y))
        places[str(block.get("id"))] = (y + 1, y + len(lines))
        y += len(lines) + 2
    height = max(height, y)
    canvas = _Canvas(WIDTH - 1, height)
    canvas.put(_STACK_LEFT, 0, "STACK")
    if heap:
        canvas.put(_HEAP_LEFT, 0, "HEAP")
    slot_rows: dict[str, int] = {}
    if rows:
        canvas.box(_STACK_LEFT, 1, _STACK_RIGHT, 2 + len(rows))
        for index, (what, slot) in enumerate(rows):
            at = 2 + index
            if what == "frame":
                canvas.horizontal(at, _STACK_LEFT, _STACK_RIGHT)
                canvas.put(_STACK_LEFT + 2, at, f" {slot['frame']} ")
                continue
            slot_rows[str(slot.get("name"))] = at
            words = f"{slot.get('name', '')}  {slot.get('value', '')}".rstrip()
            if slot.get("dead"):
                words += " ✗"
            canvas.put(_STACK_LEFT + 2, at, words)
    for _block, lines, top in layouts:
        canvas.box(_HEAP_LEFT, top, _HEAP_RIGHT, top + len(lines) + 1)
        for offset, line in enumerate(lines):
            canvas.put(_HEAP_LEFT + 2, top + 1 + offset, line)
    _arrows(canvas, rows, slot_rows, places, heap)
    return canvas.lines()


def _arrows(canvas, rows, slot_rows, places, heap) -> None:
    middle: dict[str, int] = {}
    left: dict[str, int] = {}
    for what, slot in rows:
        target = slot.get("to")
        if what != "slot" or not target:
            continue
        from_y = slot_rows[str(slot.get("name"))]
        target = str(target)
        if target in places:
            lane = _MIDDLE_LANES[middle.setdefault(target, len(middle)) % len(_MIDDLE_LANES)]
            to_y = places[target][0]
            canvas.horizontal(from_y, _STACK_RIGHT, lane)
            canvas.vertical(lane, from_y, to_y)
            canvas.horizontal(to_y, lane, _HEAP_LEFT - 1)
            canvas.put(_HEAP_LEFT - 1, to_y, "▶")
        elif target in slot_rows:
            lane = _LEFT_LANES[left.setdefault(target, len(left)) % len(_LEFT_LANES)]
            to_y = slot_rows[target]
            canvas.horizontal(from_y, lane, _STACK_LEFT)
            canvas.vertical(lane, from_y, to_y)
            canvas.horizontal(to_y, lane, _STACK_LEFT - 1)
            canvas.put(_STACK_LEFT - 1, to_y, "▶")
    right: dict[str, int] = {}
    for block in heap:
        target = block.get("to")
        if not target or str(target) not in places:
            continue
        target = str(target)
        lane = _RIGHT_LANES[right.setdefault(target, len(right)) % len(_RIGHT_LANES)]
        from_y = places[str(block.get("id"))][1]
        to_y = places[target][0]
        canvas.horizontal(from_y, _HEAP_RIGHT, lane)
        canvas.vertical(lane, from_y, to_y)
        canvas.horizontal(to_y, _HEAP_RIGHT + 1, lane)
        canvas.put(_HEAP_RIGHT + 1, to_y, "◀")


def _lifetimes(visual: Visual, step: dict) -> list[str]:
    current = int(step.get("line", 0))
    source = visual.source.split("\n")
    column = 6
    code_width = max((len(line) for line in source), default=0)
    names = "".join(f"{str(bar['name']):^{column}}" for bar in visual.bars)
    found = [f"{'':>7}{'':<{code_width}} {names}".rstrip()]
    bad = {(int(item["line"]), str(item["bar"])) for item in step.get("bad", [])}
    for number, line in enumerate(source, 1):
        marker = "▶" if number == current else " "
        cells = ""
        for bar in visual.bars:
            start, end = int(bar["from"]), int(bar["to"])
            first, middle, last = _BARS[str(bar.get("kind", "shared"))]
            char = " "
            if start <= number <= min(end, current):
                char = first if number == start else last if number == end else middle
            if (number, str(bar["name"])) in bad and number <= current:
                char = "✗"
            cells += f"{char:^{column}}"
        found.append(f"{marker} {number:>2} │ {line:<{code_width}} {cells}".rstrip())
    kinds = {str(bar.get("kind", "shared")) for bar in visual.bars}
    legend = "   ".join(text for name, text in _BAR_LEGEND.items() if name in kinds)
    return [*found, "", legend + ("   ✗ conflict" if bad else "")]


def _threads(visual: Visual, index: int) -> list[str]:
    time_width = 6
    lanes = visual.lanes
    width = (WIDTH - 2 - time_width - len(lanes) - 1) // max(len(lanes), 1)
    columns = [time_width, *([width] * len(lanes))]

    def rule(left: str, middle: str, right: str) -> str:
        return left + middle.join("─" * item for item in columns) + right

    def row(cells: list[str]) -> str:
        return (
            "│"
            + "│".join(f"{cell:<{col}}" for cell, col in zip(cells, columns, strict=False))
            + "│"
        )

    found = [rule("┌", "┬", "┐"), row(["time", *lanes]), rule("├", "┼", "┤")]
    for number, step in enumerate(visual.steps[: index + 1]):
        marker = "▶" if number == index else " "
        cells = [str(cell) for cell in step.get("cells", [])]
        found.append(row([f"{marker}{step.get('at', number + 1)}", *cells]))
    return [*found, rule("└", "┴", "┘")]


def render(visual: Visual, index: int, steps: tuple[dict, ...] | None = None) -> str:
    """One step of a picture, as plain text. `steps` are the ones a trace printed."""
    steps = visual.steps if steps is None else steps
    if not steps:
        return f"{visual.title}\n\nThis picture has no steps yet."
    index = max(0, min(index, len(steps) - 1))
    step = steps[index]
    lines = [visual.title, ""]
    if visual.kind == "lifetimes":
        lines += _lifetimes(visual, step)
    elif visual.kind == "threads":
        lines += _threads(visual, index)
    elif visual.kind == "art":
        if visual.source:
            lines += [*_source_lines(visual.source, step.get("line")), ""]
        lines += str(step.get("art", "")).strip("\n").split("\n")
    else:
        if visual.source:
            lines += [*_source_lines(visual.source, step.get("line")), ""]
        lines += _memory(step)
    if step.get("note"):
        lines += ["", *_wrap(str(step["note"]))]
    if visual.about:
        lines += ["", *_wrap(visual.about)]
    lines += ["", f"Step {index + 1} of {len(steps)}"]
    return "\n".join(lines)


def parse_trace(output: str) -> tuple[dict, ...]:
    """The steps a level's program printed. Its output is untrusted, so only known fields count."""
    steps: list[dict] = []
    for line in output.splitlines():
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        steps.append(_clean_step(data))
        if len(steps) >= MAX_TRACE_STEPS:
            break
    return tuple(steps)


def _plain(value: object) -> str:
    return sanitize(str(value)).replace("\n", " ")[:MAX_TRACE_TEXT]


def _clean_step(data: dict) -> dict:
    step: dict = {"note": _plain(data.get("note", ""))}
    if isinstance(data.get("line"), int):
        step["line"] = data["line"]
    step["stack"] = [
        {key: _plain(item[key]) for key in ("name", "value", "to", "frame") if key in item}
        for item in data.get("stack", [])
        if isinstance(item, dict)
    ][:12]
    heap = []
    for item in data.get("heap", []):
        if not isinstance(item, dict):
            continue
        block = {key: _plain(item[key]) for key in ("id", "label", "text", "to") if key in item}
        if isinstance(item.get("cells"), list):
            block["cells"] = [_plain(cell)[:8] for cell in item["cells"]][:24]
        if item.get("freed"):
            block["freed"] = True
        heap.append(block)
    step["heap"] = heap[:8]
    return step


def problems(visual: Visual, steps: tuple[dict, ...] | None = None) -> list[str]:
    """What's wrong with a picture: lines too wide, or arrows and bars that go nowhere."""
    found: list[str] = []
    steps = visual.steps if steps is None else steps
    source_length = len(visual.source.split("\n")) if visual.source else 0
    for number, step in enumerate(steps, 1):
        where = f"'{visual.title}' step {number}"
        if visual.kind == "lifetimes" or (visual.source and "line" in step):
            if not 0 < int(step.get("line", 0)) <= source_length:
                found.append(f"{where} points at a line that isn't there.")
        if visual.kind in ("memory", "trace"):
            found += _memory_problems(step, where)
        if visual.kind == "threads" and len(step.get("cells", [])) != len(visual.lanes):
            found.append(f"{where} needs one cell for each lane.")
        try:
            text = render(visual, number - 1, steps)
        except (KeyError, TypeError, ValueError) as exc:
            found.append(f"{where} can't be drawn: {exc!r}")
            continue
        wide = [line for line in text.split("\n") if cell_len(line) > WIDTH]
        if wide:
            found.append(f"{where} is wider than {WIDTH} columns: {wide[0]}")
    for bar in visual.bars:
        if str(bar.get("kind", "shared")) not in _BARS:
            found.append(f"'{visual.title}' has a bar of an unknown kind.")
        if not 0 < int(bar["from"]) <= int(bar["to"]) <= source_length:
            found.append(f"'{visual.title}' has a bar outside the code: {bar['name']}")
    return found


def _memory_problems(step: dict, where: str) -> list[str]:
    found = []
    heap = step.get("heap", [])
    stack = step.get("stack", [])
    names = {str(block.get("id")) for block in heap} | {str(slot.get("name")) for slot in stack}
    for item in [*stack, *heap]:
        if item.get("to") and str(item["to"]) not in names:
            found.append(f"{where} has an arrow to {item['to']}, which isn't there.")
    for slot in stack:
        words = f"{slot.get('name', '')}  {slot.get('value', '')}"
        if cell_len(words) + (2 if slot.get("dead") else 0) > _INNER:
            found.append(f"{where}: this doesn't fit in a stack box: {words}")
    for block in heap:
        for line in _heap_lines(block):
            if cell_len(line) > _INNER:
                found.append(f"{where}: this doesn't fit in a heap box: {line}")
    return found
