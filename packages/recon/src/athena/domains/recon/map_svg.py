"""The map as one picture: an SVG, or an HTML page with the same picture and each node's details.

Pure: a graph from `netmap.merge` goes in, text comes out. No clock, no reading, no network and
no JavaScript. Every string from the graph is untrusted. It's cleaned by `netmap.clean`, loses its
bidi and XML-invalid characters, is escaped, and only ever becomes text. Nothing from the graph
becomes a tag, attribute, id, class, style or URL: every name in the markup is written here.

The drawing has four columns, left to right: this machine, with Bluetooth below it; the router,
with the places this machine talks to through it; the home devices, in boxes by group; and the
internet, with its organisations. Each box is as tall as its own text needs, so boxes never
overlap and a long label wraps instead of running on.
"""

import re
from dataclasses import dataclass
from xml.sax.saxutils import escape

from athena.domains.recon import netmap

SVG_NS = "http://www.w3.org/2000/svg"  # The only "http" the output may hold.
PRIVACY = (
    "This drawing shows details of your home network: its devices and what they offer. "
    "Think before you share it."
)
OTHER = "Other and unknown"
MAX_PER_GROUP = 20  # Devices drawn in one group before "and N more".
BADGE = {"high": "!! FIX SOON", "medium": "! FIX", "low": "! NOTE", "info": "INFO"}
MARK_STYLE = {"high": "mark-high", "medium": "mark-medium", "low": "mark-low", "info": "mark-low"}
SEVERITY_ORDER = ("high", "medium", "low", "info")

# Sizes in pixels. Text width is estimated per character: a little wide, so it fits.
CHAR = 7.6
BADGE_CHAR = 8.0
LINE = 17
BASELINE = 13
HEAD = 20
BADGE_H = 16
PAD = 10
MARGIN = 24
GAP = 18
LANE = 56  # The space between columns, where lines run.
SEG_GAP = 6
CARD_W = 240
CHIP_W = 200
CHIP_GAP = 8
COLS = 2
BOX_W = COLS * CHIP_W + (COLS - 1) * CHIP_GAP + 2 * PAD
WIDTH = 2 * MARGIN + 2 * BOX_W + 2 * CARD_W + 3 * LANE
FULL = int((WIDTH - 2 * MARGIN) // CHAR)  # Characters across the whole width.
COL_A = MARGIN
COL_B = COL_A + BOX_W + LANE
COL_C = COL_B + CARD_W + LANE
COL_D = COL_C + BOX_W + LANE

_BIDI = re.compile("[\u200e\u200f\u061c\u202a-\u202e\u2066-\u2069]")
_NOT_XML = re.compile("[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_URL = re.compile(r"(?i)(?<![a-z])https?(?=[:/])")
_CALL = re.compile(r"(?i)url\(")

CSS = """
:root { --bg: #ffffff; --ink: #1f2328; --muted: #59636e; --card: #ffffff; --box: #f6f8fa;
  --edge-line: #57606a; --rule: #8c959f; --high: #b42318; --high-ink: #ffffff;
  --medium: #b54708; --medium-ink: #ffffff; --low: #fedf89; --low-ink: #3d2b00;
  --info: #d0d5dd; --info-ink: #1d2939; --mark-high: #b42318; --mark-medium: #a04100;
  --mark-low: #7a5200; color-scheme: light dark; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0d1117; --ink: #e6edf3; --muted: #9198a1; --card: #161b22; --box: #11161d;
    --edge-line: #8b949e; --rule: #484f58; --high: #f97066; --high-ink: #1a0704;
    --medium: #fdb022; --medium-ink: #1f1400; --low: #5c4a12; --low-ink: #fef0c7;
    --info: #30363d; --info-ink: #e6edf3; --mark-high: #ff8a80; --mark-medium: #fdb022;
    --mark-low: #e3c25b; } }
.page { fill: var(--bg); }
text { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; font-size: 13px;
  fill: var(--ink); }
.summary { font-size: 15px; font-weight: 600; }
.privacy, .more, .fact { fill: var(--muted); }
.head { font-weight: 700; }
.head1 { font-weight: 600; fill: var(--muted); }
.box-title, .label { font-weight: 600; }
.new { font-weight: 700; }
.mark-high, .mark-medium { font-weight: 700; }
.mark-high { fill: var(--mark-high); }
.mark-medium { fill: var(--mark-medium); }
.mark-low { fill: var(--mark-low); }
.box { fill: var(--box); stroke: var(--rule); stroke-width: 1; }
.card, .chip { fill: var(--card); stroke: var(--rule); stroke-width: 1; }
.edge { fill: none; stroke: var(--edge-line); stroke-width: 1.5; }
.badge.high { fill: var(--high); }
.badge.medium { fill: var(--medium); }
.badge.low { fill: var(--low); }
.badge.info { fill: var(--info); }
.badge-text { font-size: 11px; font-weight: 700; }
.badge-text.high { fill: var(--high-ink); }
.badge-text.medium { fill: var(--medium-ink); }
.badge-text.low { fill: var(--low-ink); }
.badge-text.info { fill: var(--info-ink); }
@media print {
  :root { --bg: #ffffff; --ink: #000000; --muted: #1f1f1f; --card: #ffffff; --box: #ffffff;
    --edge-line: #000000; --rule: #000000; }
  .badge.high, .badge.medium, .badge.low, .badge.info { fill: #ffffff; stroke: #000000; }
  .badge-text.high, .badge-text.medium, .badge-text.low, .badge-text.info { fill: #000000; }
  .mark-high, .mark-medium, .mark-low { fill: #000000; }
}
"""
PAGE_CSS = """
body { margin: 0; background: var(--bg); color: var(--ink); font-size: 15px; line-height: 1.45;
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 1600px; margin: 0 auto; padding: 16px; }
svg.map { display: block; width: 100%; height: auto; }
.details h2 { font-size: 18px; margin: 24px 0 8px; }
details { margin: 6px 0; padding-left: 10px; border-left: 3px solid var(--rule); }
summary { cursor: pointer; font-weight: 600; }
ul { margin: 4px 0 8px 18px; padding: 0; }
li { margin: 2px 0; overflow-wrap: anywhere; }
@media print { main { max-width: none; padding: 0; } details { break-inside: avoid; } }
"""
SEV_CLASS = {"high": "high", "medium": "medium", "low": "low", "info": "info"}


# ---- Text. Every string from the graph passes through here.


def _text(value: object, cap: int = 80) -> str:
    """Untrusted text made safe to write: one line, capped, no bidi or XML-invalid characters,
    and no link or call left in it. Escaping comes later, in `_esc`."""
    text = netmap.clean(value, cap)
    text = _NOT_XML.sub("", _BIDI.sub("", text))
    text = _URL.sub(lambda m: "hxxps" if m.group(0)[-1] in "sS" else "hxxp", text)
    return _CALL.sub("url[", text)


def _esc(text: str) -> str:
    return escape(text, {'"': "&quot;", "'": "&#39;"})


def _n(value: float) -> str:
    return f"{value:g}"


def _wrap(text: str, chars: int) -> list[str]:
    """Words to lines no wider than `chars`. A word longer than a line is cut."""
    lines: list[str] = []
    current = ""
    for word in text.split():
        while len(word) > chars:
            if current:
                lines.append(current)
                current = ""
            lines.append(word[:chars])
            word = word[chars:]
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= chars:
            current += " " + word
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


# ---- Shapes and layout. Pure: sizes come from the text, so the same graph gives the same layout.


@dataclass(frozen=True)
class Shape:
    kind: str  # "box", "card", "chip", "badge" or "text"
    x: float
    y: float
    w: float = 0.0
    h: float = 0.0
    parent: int = -1  # Index of the box or card this sits in, or -1.
    text: str = ""
    style: str = ""  # A fixed word from this module: a text style, or a severity for a badge.
    title: str = ""
    badge: str = ""
    details: tuple = ()


@dataclass(frozen=True)
class Layout:
    width: float
    height: float
    summary: str
    shapes: tuple
    paths: tuple  # Each is a tuple of (x, y) points. Lines join boxes; they're drawn beneath.


@dataclass(frozen=True)
class _Item:
    """A node as it's drawn: a badge for its worst finding, then its text lines."""

    title: str
    badge: str
    severity: str
    lines: tuple  # ((style, text), ...)
    details: tuple
    width: float

    @property
    def height(self) -> float:
        return 2 * PAD + _block(self)


def _block(item: _Item) -> float:
    return (BADGE_H + 6 if item.badge else 0) + len(item.lines) * LINE


def _severity(mark: dict) -> str:
    found = mark.get("severity")
    return found if found in SEVERITY_ORDER else "low"


def _item(graph: dict, node: dict, width: float) -> _Item:
    chars = int((width - 2 * PAD) // CHAR)
    marks = [m for m in node.get("marks") or [] if isinstance(m, dict)]
    severity = min((_severity(m) for m in marks), key=SEVERITY_ORDER.index) if marks else ""
    lines: list[tuple[str, str]] = [
        ("label", t) for t in _wrap(_text(node.get("label"), 70), chars)
    ]
    if node.get("new"):
        lines.append(("new", "* new since the last scan"))
    facts = " · ".join(f for f in (_text(x, 80) for x in node.get("facts") or []) if f)
    lines += [("fact", t) for t in _wrap(facts, chars)]
    for mark in marks:
        sign = "!!" if _severity(mark) == "high" else "!"
        words = f"{sign} {_text(mark.get('text'), 60)}"
        lines += [(MARK_STYLE[_severity(mark)], t) for t in _wrap(words, chars)]
    details = tuple(_text(line, 400) for line in netmap.details(graph, node.get("id", "")))
    return _Item(
        title=_text(node.get("label"), 70),
        badge=BADGE[severity] if severity else "",
        severity=severity,
        lines=tuple(lines),
        details=details,
        width=width,
    )


def _title(text: str) -> _Item:
    return _Item(text, "", "", (("box-title", text),), (), BOX_W)


class _Canvas:
    def __init__(self) -> None:
        self.shapes: list[Shape] = []
        self.paths: list[tuple] = []

    def add(self, **fields) -> int:
        self.shapes.append(Shape(**fields))
        return len(self.shapes) - 1

    def line(self, *points: tuple) -> None:
        self.paths.append(points)


def _para(canvas: _Canvas, text: str, x: float, y: float, style: str) -> float:
    """Wrapped text across the page. Returns the y under it."""
    for piece in _wrap(text, FULL):
        canvas.add(kind="text", x=x, y=y + BASELINE, text=piece, style=style)
        y += LINE
    return y


def _lines(canvas: _Canvas, item: _Item, x: float, top: float, parent: int) -> float:
    if item.badge:
        canvas.add(
            kind="badge",
            x=x,
            y=top,
            w=len(item.badge) * BADGE_CHAR + 12,
            h=BADGE_H,
            parent=parent,
            text=item.badge,
            style=item.severity,
        )
        top += BADGE_H + 6
    for style, text in item.lines:
        canvas.add(kind="text", x=x, y=top + BASELINE, parent=parent, text=text, style=style)
        top += LINE
    return top


def _card(canvas: _Canvas, item: _Item, x: float, y: float, kind: str, parent: int = -1) -> int:
    index = canvas.add(
        parent=parent,
        kind=kind,
        x=x,
        y=y,
        w=item.width,
        h=item.height,
        title=item.title,
        badge=item.badge,
        details=item.details,
    )
    _lines(canvas, item, x + PAD, y + PAD, index)
    return index


def _flow(segments: list, x: float, y: float, canvas: _Canvas | None = None, parent: int = -1):
    """Heads, chip grids and plain lines, one under another. Without a canvas it only measures.

    Each segment is ("head", text, level), ("chips", [items]) or ("text", text).
    """
    for segment in segments:
        kind = segment[0]
        if kind == "head":
            level = segment[2]
            if canvas is not None:
                canvas.add(
                    kind="text",
                    x=x + PAD + 12 * level,
                    y=y + 14,
                    parent=parent,
                    text=segment[1],
                    style="head" if level == 0 else "head1",
                )
            y += HEAD
        elif kind == "text":
            if canvas is not None:
                canvas.add(
                    kind="text",
                    x=x + PAD,
                    y=y + BASELINE,
                    parent=parent,
                    text=segment[1],
                    style="more",
                )
            y += LINE + 4
        else:
            items = segment[1]
            for start in range(0, len(items), COLS):
                row = items[start : start + COLS]
                if canvas is not None:
                    for column, item in enumerate(row):
                        cx = x + PAD + column * (CHIP_W + CHIP_GAP)
                        _card(canvas, item, cx, y, "chip", parent)
                y += max(item.height for item in row) + CHIP_GAP
            if items:
                y -= CHIP_GAP
        y += SEG_GAP
    return y


def _box_height(header: _Item, segments: list) -> float:
    return PAD + _block(header) + 6 + _flow(segments, 0, 0) + PAD


def _box(canvas: _Canvas, header: _Item, segments: list, x: float, y: float) -> float:
    height = _box_height(header, segments)
    index = canvas.add(
        kind="box",
        x=x,
        y=y,
        w=BOX_W,
        h=height,
        title=header.title,
        badge=header.badge,
        details=header.details,
    )
    body = y + PAD + _block(header) + 6
    _lines(canvas, header, x + PAD, y + PAD, index)
    _flow(segments, x, body, canvas, index)
    return y + height


def _group_by(nodes: list[dict], level: int) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = {}
    for node in nodes:
        under = node.get("under") or []
        title = _text(under[level], 80) if len(under) > level else ""
        groups.setdefault(title or OTHER, []).append(node)
    return groups


def _more(count: int, where: str) -> str:
    return f"and {count} more: athena recon {where}"


def _device_boxes(graph: dict, devices: list[dict]) -> list[tuple]:
    boxes = []
    for title, members in _group_by(devices, 0).items():
        shown = members[:MAX_PER_GROUP]
        segments: list = [("chips", [_item(graph, n, CHIP_W) for n in shown])]
        if len(members) > len(shown):
            segments.append(("text", _more(len(members) - len(shown), "network devices")))
        boxes.append((_title(f"{title} ({len(members)})"), segments))
    return boxes


def _bluetooth_box(graph: dict, adapter: dict | None, devices: list[dict]) -> tuple:
    segments: list = []
    for section, members in _group_by(devices, 0).items():
        segments.append(("head", f"{section} ({len(members)})", 0))
        for kind, kin in _group_by(members, 1).items():
            segments.append(("head", f"{kind} ({len(kin)})", 1))
            shown = kin[:MAX_PER_GROUP]
            segments.append(("chips", [_item(graph, n, CHIP_W) for n in shown]))
            if len(kin) > len(shown):
                segments.append(("text", _more(len(kin) - len(shown), "radio devices")))
    header = _item(graph, adapter, BOX_W) if adapter else _title("Bluetooth")
    return header, segments


def _branch(
    canvas: _Canvas,
    items: list[_Item],
    x_from: float,
    mid: float,
    start: float,
    spine: float,
    x_to: float,
) -> None:
    """Cards stacked at x_to, joined to a point at mid by a line down the gutter at `spine`."""
    mids, y = [], start
    for item in items:
        _card(canvas, item, x_to, y, "card")
        mids.append(y + item.height / 2)
        y += item.height + GAP
    if not mids:
        return
    canvas.line((x_from, mid), (spine, mid), (spine, mids[-1]))
    for height in mids:
        canvas.line((spine, height), (x_to, height))


def layout(graph: dict) -> Layout:
    """Where every box, card, chip and line goes. The same graph always gives the same layout."""
    nodes = [n for n in graph.get("nodes") or [] if isinstance(n, dict)]
    edges = [e for e in graph.get("edges") or [] if isinstance(e, dict)]
    came_from: dict = {}
    for edge in edges:
        came_from.setdefault(edge.get("to"), edge)

    def of(kind: str) -> list[dict]:
        return [n for n in nodes if n.get("type") == kind]

    machine = next(iter(of("machine")), None)
    router = next(iter(of("router")), None)
    internet = next(iter(of("internet")), None)
    adapter = next(iter(of("adapter")), None)
    places = of("place")

    def source(node: dict) -> object:
        return came_from.get(node.get("id"), {}).get("from")

    home_places = [p for p in places if source(p) != "internet"]
    internet_places = [p for p in places if source(p) == "internet"]
    link = _text(came_from.get(router.get("id") if router else None, {}).get("link"), 60)
    if router and link:
        router = {**router, "facts": [f"via {link}", *(router.get("facts") or [])]}

    canvas = _Canvas()
    summary = _text(netmap.summary(graph).plain, 300)
    y = _para(canvas, summary, MARGIN, MARGIN, "summary")
    y = _para(canvas, PRIVACY, MARGIN, y + 2, "privacy")
    y_chan = y + 12
    top = y_chan + 28

    # Sizes first, so the machine can sit level with the middle of the devices.
    device_boxes = _device_boxes(graph, of("device"))
    heights = [_box_height(header, segments) for header, segments in device_boxes]
    total = sum(heights) + GAP * (len(heights) - 1) if heights else 0.0
    machine_item = _item(graph, machine, CARD_W) if machine else None
    machine_h = machine_item.height if machine_item else 0.0
    hub_y = top
    if machine_item:
        hub_y = max(top, top + total / 2 - machine_h / 2)
    machine_x = COL_A + BOX_W - CARD_W  # Right-aligned, so its lines meet the gutter.
    machine_mid = hub_y + machine_h / 2
    if machine_item:
        _card(canvas, machine_item, machine_x, hub_y, "card")
    router_h = 0.0
    router_mid = hub_y
    if router:
        router_item = _item(graph, router, CARD_W)
        router_h = router_item.height
        _card(canvas, router_item, COL_B, hub_y, "card")
        router_mid = hub_y + router_h / 2
        gutter = COL_A + BOX_W + LANE / 2
        if machine_item:
            canvas.line(
                (COL_A + BOX_W, machine_mid),
                (gutter, machine_mid),
                (gutter, router_mid),
                (COL_B, router_mid),
            )

    # Bluetooth, in its own box under this machine.
    bt_top = hub_y + machine_h + GAP if machine_item else top
    if machine_item:
        centre = machine_x + CARD_W / 2
        canvas.line((centre, hub_y + machine_h), (centre, bt_top))
    _box(canvas, *_bluetooth_box(graph, adapter, of("bluetooth")), COL_A, bt_top)

    # The home devices, in boxes by group. A bus from the router reaches each box.
    anchors = []
    y = top
    for (header, segments), height in zip(device_boxes, heights, strict=True):
        anchors.append(y + PAD + 9)
        _box(canvas, header, segments, COL_C, y)
        y += height + GAP
    if router and anchors:
        bus = COL_B + CARD_W + LANE / 2
        canvas.line((COL_B + CARD_W, router_mid), (bus, router_mid))
        canvas.line((bus, min([*anchors, router_mid])), (bus, max([*anchors, router_mid])))
        for anchor in anchors:
            canvas.line((bus, anchor), (COL_C, anchor))

    # This machine's own places: the router's, or this machine's when there's no router.
    if router:
        home_anchor, home_mid, home_top = COL_B, router_mid, hub_y + router_h + GAP
    elif machine_item:
        home_anchor, home_mid, home_top = COL_A + BOX_W, machine_mid, hub_y
    else:
        home_anchor, home_mid, home_top = None, 0.0, 0.0
    if home_anchor is not None and home_places:
        items = [_item(graph, p, CARD_W) for p in home_places]
        _branch(canvas, items, home_anchor, home_mid, home_top, COL_A + BOX_W + LANE / 2, COL_B)

    # The internet, at the top right, with its organisations beneath it.
    if internet:
        internet_item = _item(graph, internet, CARD_W)
        _card(canvas, internet_item, COL_D, top, "card")
        below = top + internet_item.height + GAP
        orgs = [_item(graph, n, CARD_W) for n in of("organisation")]
        orgs += [_item(graph, p, CARD_W) for p in internet_places]
        _branch(
            canvas,
            orgs,
            COL_D,
            top + internet_item.height / 2,
            below,
            COL_C + BOX_W + LANE / 2,
            COL_D,
        )
        # From the router (or this machine) up over the devices, and down into the internet.
        if router:
            source_x, source_y = COL_B + CARD_W / 2, hub_y
        elif machine_item:
            source_x, source_y = machine_x + CARD_W / 2, hub_y
        else:
            source_x = None
        if source_x is not None:
            reach = COL_D + CARD_W / 2
            canvas.line((source_x, source_y), (source_x, y_chan), (reach, y_chan), (reach, top))

    # Notes and the legend go under everything, across the full width.
    shapes = canvas.shapes
    body_bottom = max(
        [top]
        + [s.y + s.h for s in shapes if s.h]
        + [py for path in canvas.paths for _px, py in path]
    )
    y = body_bottom + 2 * GAP
    notes = [_text(note, 400) for note in graph.get("notes") or [] if isinstance(note, str)]
    if notes:
        y = _para(canvas, "Notes", MARGIN, y, "head")
        for note in notes:
            y = _para(canvas, "- " + note, MARGIN, y, "note")
        y += GAP
    legend = netmap.legend(unicode=True)
    y = _para(canvas, legend[0].plain, MARGIN, y, "head")
    for line in legend[1:]:
        y = _para(canvas, _text(line.plain.strip(), 200), MARGIN, y, "legend")
    height = y + MARGIN
    return Layout(
        width=WIDTH,
        height=height,
        summary=summary,
        shapes=tuple(canvas.shapes),
        paths=tuple(canvas.paths),
    )


# ---- Markup. Only fixed names and escaped text go in.


def _tip(shape: Shape) -> str:
    text = "; ".join(shape.details)[:500]
    return f"<title>{_esc(text)}</title>" if text else ""


def _markup(lay: Layout, standalone: bool) -> str:
    kids: dict[int, list[int]] = {}
    for index, shape in enumerate(lay.shapes):
        if shape.parent >= 0:
            kids.setdefault(shape.parent, []).append(index)

    def emit(index: int) -> str:
        shape = lay.shapes[index]
        inner = "".join(emit(kid) for kid in kids.get(index, []))
        if shape.kind == "box":
            return (
                f'<g class="group">{_tip(shape)}<rect class="box" x="{_n(shape.x)}" '
                f'y="{_n(shape.y)}" width="{_n(shape.w)}" height="{_n(shape.h)}" rx="8"/>'
                f"{inner}</g>"
            )
        if shape.kind in ("card", "chip"):
            return (
                f'<g class="item">{_tip(shape)}<rect class="{shape.kind}" x="{_n(shape.x)}" '
                f'y="{_n(shape.y)}" width="{_n(shape.w)}" height="{_n(shape.h)}" rx="6"/>'
                f"{inner}</g>"
            )
        if shape.kind == "badge":
            cls = SEV_CLASS.get(shape.style, "low")
            return (
                f'<rect class="badge {cls}" x="{_n(shape.x)}" y="{_n(shape.y)}" '
                f'width="{_n(shape.w)}" height="{_n(shape.h)}" rx="4"/>'
                f'<text class="badge-text {cls}" x="{_n(shape.x + 6)}" '
                f'y="{_n(shape.y + 12)}">{_esc(shape.text)}</text>'
            )
        return (
            f'<text class="{shape.style}" x="{_n(shape.x)}" y="{_n(shape.y)}">'
            f"{_esc(shape.text)}</text>"
        )

    desc = f"{lay.summary}. {PRIVACY}"
    parts = [
        f'<svg xmlns="{SVG_NS}" width="{_n(lay.width)}" height="{_n(lay.height)}" '
        f'viewBox="0 0 {_n(lay.width)} {_n(lay.height)}" role="img" '
        'aria-labelledby="map-title map-desc" class="map">',
        '<title id="map-title">Athena map</title>',
        f'<desc id="map-desc">{_esc(desc)}</desc>',
    ]
    if standalone:  # In the HTML page, the one style sheet is the page's own.
        parts.append(f"<style>{CSS}</style>")
    parts.append(
        f'<rect class="page" x="0" y="0" width="{_n(lay.width)}" height="{_n(lay.height)}"/>'
    )
    for path in lay.paths:
        points = " L".join(f"{_n(x)} {_n(y)}" for x, y in path)
        parts.append(f'<path class="edge" d="M{points}"/>')
    parts += [emit(i) for i, shape in enumerate(lay.shapes) if shape.parent < 0]
    parts.append("</svg>")
    return "\n".join(parts)


def svg(graph: dict) -> str:
    """The map as one SVG file, with its own style. Each box's details show as its tooltip."""
    return _markup(layout(graph), standalone=True) + "\n"


def html(graph: dict) -> str:
    """The same map as an HTML page, with each node's details in a plain list under it."""
    lay = layout(graph)
    groups = []
    for shape in lay.shapes:
        if shape.kind not in ("box", "card", "chip") or not shape.details:
            continue
        name = shape.title or "Item"
        if shape.badge:
            name = f"{name} ({shape.badge})"
        items = "".join(f"<li>{_esc(line)}</li>" for line in shape.details)
        groups.append(
            f'<details open="open"><summary>{_esc(name)}</summary><ul>{items}</ul></details>'
        )
    return "\n".join(
        [
            "<!DOCTYPE html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8"/>',
            '<meta http-equiv="Content-Security-Policy" '
            "content=\"default-src 'none'; style-src 'unsafe-inline'\"/>",
            '<meta name="viewport" content="width=device-width, initial-scale=1"/>',
            '<meta name="color-scheme" content="light dark"/>',
            "<title>Athena map</title>",
            f"<style>{CSS}{PAGE_CSS}</style>",
            "</head>",
            "<body>",
            "<main>",
            _markup(lay, standalone=False),
            '<section class="details">',
            "<h2>Details</h2>",
            *groups,
            "</section>",
            "</main>",
            "</body>",
            "</html>",
            "",
        ]
    )
