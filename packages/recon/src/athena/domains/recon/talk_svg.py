"""Who talked to whom in a capture, as one picture: devices on the left, places on the right.

Pure, and as careful as `map_svg`, whose text cleaning, style and page it uses: names in a capture
are untrusted, so they only ever become escaped text, and there's no script, link or image. A
line's width shows how much was sent. A dashed line means some of it could be read by anyone on the
way.
"""

import math
from collections import defaultdict

from athena.domains.recon import packets
from athena.domains.recon.map_svg import CSS, PAGE_CSS, SVG_NS, _esc, _n, _text, _wrap

MAX_DEVICES, MAX_PLACES = 20, 30
CARD, GUTTER, MARGIN, GAP, LINE = 320, 380, 24, 12, 17
WIDTH = 2 * MARGIN + 2 * CARD + GUTTER
CHARS = 38
PRIVACY = "This drawing shows what devices did online. Think before you share it."
LINK_CSS = """
.link { fill: none; stroke: var(--edge-line); stroke-opacity: 0.45; }
.link.open { stroke: var(--high); stroke-opacity: 0.8; stroke-dasharray: 7 5; }
"""


def svg(data: dict) -> str:
    return _picture(packets.talk(data), standalone=True) + "\n"


def html(data: dict) -> str:
    """The picture, with every line of it as a plain list below."""
    talk = packets.talk(data)
    lists = []
    for device in talk["devices"]:
        rows = "".join(
            f"<li>{_esc(_text(place, 80))}: {_esc(packets.size(link['bytes']))}"
            f"{' (some of it readable by anyone on the way)' if link['open'] else ''}</li>"
            for place, link in sorted(device["places"].items(), key=lambda p: -p[1]["bytes"])
        )
        lists.append(
            f'<details open="open"><summary>{_esc(_text(device["name"], 80))}</summary>'
            f"<ul>{rows}</ul></details>"
        )
    policy = "default-src 'none'; style-src 'unsafe-inline'"
    return "\n".join(
        [
            "<!DOCTYPE html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8"/>',
            f'<meta http-equiv="Content-Security-Policy" content="{policy}"/>',
            '<meta name="viewport" content="width=device-width, initial-scale=1"/>',
            '<meta name="color-scheme" content="light dark"/>',
            "<title>Athena: who talked to whom</title>",
            f"<style>{CSS}{PAGE_CSS}{LINK_CSS}</style>",
            "</head>",
            "<body>",
            "<main>",
            _picture(talk, standalone=False),
            '<section class="details">',
            "<h2>Details</h2>",
            *lists,
            "</section>",
            "</main>",
            "</body>",
            "</html>",
            "",
        ]
    )


def _stack(cards: list[tuple[str, str]], top: float) -> tuple[list[tuple], float]:
    """Cards one under another, each as tall as its text: (y, height, title lines, note lines)."""
    out, y = [], top
    for title, note in cards:
        lines, notes = _wrap(_text(title), CHARS), _wrap(_text(note), CHARS)
        height = 20 + LINE * (len(lines) + len(notes))
        out.append((y, height, lines, notes))
        y += height + GAP
    return out, y


def _picture(talk: dict, standalone: bool) -> str:
    devices = talk["devices"][:MAX_DEVICES]
    total: dict[str, int] = defaultdict(int)
    for device in devices:
        for place, link in device["places"].items():
            total[place] += link["bytes"]
    places = sorted(total, key=lambda p: (-total[p], p))[:MAX_PLACES]
    left = [(d["name"], f"{d['kind']}, {packets.size(d['bytes'])}") for d in devices]

    def height_of(place: str) -> float:
        """Near the devices that use it, so fewer lines cross."""
        used = [(i, d["places"][place]["bytes"]) for i, d in enumerate(devices)
                if place in d["places"]]  # fmt: skip
        return sum(i * (b + 1) for i, b in used) / sum(b + 1 for _i, b in used)

    places.sort(key=lambda p: (height_of(p), -total[p], p))
    top = MARGIN + 3 * LINE + GAP
    lefts, end_left = _stack(left, top)
    rights, end_right = _stack([(p, packets.size(total[p])) for p in places], top)
    bottom = max(end_left, end_right)
    notes = []
    if (more := len(talk["devices"]) - len(devices)) > 0:
        notes.append(f"and {more} quieter devices")
    if (more := len(total) - len(places)) > 0:
        notes.append(f"and {more} smaller places")
    notes.append("A wider line carried more. A dashed line could be read by anyone on the way.")
    height = bottom + LINE * len(notes) + MARGIN
    title = (
        f"Who talked to whom: {len(talk['devices'])} "
        f"{'device' if len(talk['devices']) == 1 else 'devices'}, {len(total)} "
        f"{'place' if len(total) == 1 else 'places'}"
    )
    parts = [
        f'<svg xmlns="{SVG_NS}" width="{_n(WIDTH)}" height="{_n(height)}" '
        f'viewBox="0 0 {_n(WIDTH)} {_n(height)}" role="img" '
        'aria-labelledby="talk-title talk-desc" class="map">',
        '<title id="talk-title">Who talked to whom</title>',
        f'<desc id="talk-desc">{_esc(f"{title}. {PRIVACY}")}</desc>',
    ]
    if standalone:
        parts.append(f"<style>{CSS}{LINK_CSS}</style>")
    parts.append(f'<rect class="page" x="0" y="0" width="{_n(WIDTH)}" height="{_n(height)}"/>')
    parts.append(_words("summary", MARGIN, MARGIN + 14, title))
    parts.append(_words("privacy", MARGIN, MARGIN + 14 + LINE, PRIVACY))
    start, stop = MARGIN + CARD, MARGIN + CARD + GUTTER
    bend = GUTTER / 2
    for device, (y, tall, *_lines) in zip(devices, lefts, strict=True):
        for place, (y2, tall2, *_more) in zip(places, rights, strict=True):
            if link := device["places"].get(place):
                a, b = round(y + tall / 2, 1), round(y2 + tall2 / 2, 1)
                wide = round(min(12.0, 1 + 1.5 * math.log10(1 + link["bytes"] / 1000)), 1)
                parts.append(
                    f'<path class="link{" open" if link["open"] else ""}" stroke-width="{wide}" '
                    f'd="M{_n(start)} {a} C{_n(start + bend)} {a} {_n(stop - bend)} {b} '
                    f'{_n(stop)} {b}"/>'
                )
    for x, stack in ((MARGIN, lefts), (stop, rights)):
        for y, tall, lines, more_lines in stack:
            parts.append(
                f'<rect class="card" x="{_n(x)}" y="{_n(y)}" width="{CARD}" height="{_n(tall)}" '
                'rx="6"/>'
            )
            at = y + 23
            for style, group in (("label", lines), ("fact", more_lines)):
                for line in group:
                    parts.append(_words(style, x + 10, at, line))
                    at += LINE
    for number, note in enumerate(notes):
        parts.append(_words("fact", MARGIN, bottom + LINE * (number + 1), note))
    parts.append("</svg>")
    return "\n".join(parts)


def _words(style: str, x: float, y: float, text: str) -> str:
    return f'<text class="{style}" x="{_n(x)}" y="{_n(y)}">{_esc(text)}</text>'
