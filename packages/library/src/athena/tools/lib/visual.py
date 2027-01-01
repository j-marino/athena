"""The library as a picture: what it's made of, and how its notes connect."""

from collections.abc import Callable
from datetime import datetime, timedelta

from rich.text import Text
from textual.widgets import Tree

from athena.core.sanitize import sanitize
from athena.domains.library import format as fmt
from athena.domains.library import state
from athena.tools.lib import wire

WEEKS = 12
# Each group on the map, with its colour.
GROUPS = {
    "dead_end": ("Dead ends", "red"),
    "attempt": ("Other attempts", "cyan"),
    "finding": ("Findings", "blue"),
    "decision": ("Decisions", "bright_white"),
    "playbook": ("Playbooks", "green"),
    "inbox": ("Inbox", "yellow"),
    "handoff": ("Handoffs", "blue"),
}
RELATIONS = {
    "supersedes": "replaces",
    "superseded_by": "replaced by",
    "related": "related to",
}


def key(item: state.Item) -> str:
    return f"{item.library.scope}:{item.entry.id}"


def trust(item: state.Item) -> tuple[str, str]:
    """An item's mark and colour."""
    if item.stale or item.expired or item.needs_review:
        return "!", "red"
    return ("✓", "green") if item.trusted else ("?", "yellow")


def strip(items: list[state.Item], now: datetime, width: int = 40) -> Text:
    """Three lines: how much is trusted, when notes were added, and what they are."""
    active = [item for item in items if item.active]
    counts = {"✓": 0, "?": 0, "!": 0}
    for item in active:
        counts[trust(item)[0]] += 1
    text = Text(no_wrap=True, overflow="ellipsis")
    used = 0
    for mark, style, words in (
        ("✓", "green", "trusted"),
        ("?", "yellow", "not read yet"),
        ("!", "red", "stale or doubted"),
    ):
        size = round(counts[mark] / max(1, len(active)) * width)
        size = min(width - used, max(size, 1 if counts[mark] else 0))
        used += size
        text.append("█" * size, style=style)
        counts[mark] = (counts[mark], style, words)
    for count, style, words in counts.values():
        text.append(f"  {count}", style=f"bold {style}").append(f" {words}", style="dim")
    weeks = [0] * WEEKS
    for item in items:
        back = (now - fmt.parse_time(item.entry.created_at)) // timedelta(days=7)
        if 0 <= back < WEEKS:
            weeks[WEEKS - 1 - back] += 1
    most = max(1, *weeks)
    text.append("\n")
    for count in weeks:
        text.append("▁▂▃▄▅▆▇█"[round(count / most * 7)], style="cyan" if count else "dim")
    text.append(f"  added over the last {WEEKS} weeks\n", style="dim")
    for name, (title, style) in GROUPS.items():
        if count := sum(wire.entry_label(item) == name for item in active):
            text.append(f"{count}", style=f"bold {style}")
            text.append(f" {title.lower()}   ", style="dim")
    return text


def draw(
    tree: Tree, items: list[state.Item], links: Callable[[state.Item], list[tuple[str, str]]]
) -> None:
    """Every note under its kind, with the notes it links to beneath it."""
    tree.clear()
    tree.root.set_label(Text(f"Library ({len(items)})", style="bold"))
    by_id = {item.entry.id: item for item in items}
    for name, (title, style) in GROUPS.items():
        inside = [item for item in items if wire.entry_label(item) == name]
        if not inside:
            continue
        group = tree.root.add(Text(f"{title} ({len(inside)})", style=f"bold {style}"), expand=True)
        for item in inside:
            linked = [(rel, by_id[other]) for rel, other in links(item) if other in by_id]
            node = group.add(_label(item), data=key(item), expand=True, allow_expand=bool(linked))
            for relation, other in linked:
                node.add_leaf(_label(other, f"{RELATIONS[relation]} "), data=key(other))
    tree.root.expand()


def _label(item: state.Item, before: str = "") -> Text:
    mark, style = trust(item)
    text = Text(before, style="dim italic", no_wrap=True)
    return text.append(f"{mark} ", style=f"not italic {style}").append(
        sanitize(item.entry.title), style="default not italic not dim"
    )
