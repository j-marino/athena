"""The Tokens saved page: what agents were sent, next to what the full JSON would have been."""

from collections.abc import Iterator
from datetime import date, timedelta

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static

from athena.core import agent_output
from athena.core.sanitize import sanitize
from athena.tui.pane import ToolPane

DAYS = 14
ROWS = 8
BAR = 24
HEIGHT = 4
EMPTY = (
    "Nothing measured yet.\n\nEach time an agent runs a command with --format agent, Athena notes "
    "how long its answer was, and how long the full JSON would have been. To tell your agents "
    "about it: athena agent instructions --write AGENTS.md"
)
HOW = (
    "Measured in bytes each time an agent asked, against the same answer as --json. Tokens are an "
    "estimate, at 4 bytes each. Only sizes and command names are kept."
)


def short(number: int) -> str:
    for size, unit in ((1_000_000, "M"), (1_000, "k")):
        if abs(number) >= size:
            return f"{number / size:.1f}{unit}"
    return str(number)


def by_day(events: list[dict], today: date) -> list[tuple[date, int]]:
    """Tokens saved on each of the last days, with the days nothing was asked."""
    days = {today - timedelta(days=back): 0 for back in reversed(range(DAYS))}
    for event in events:
        day = date.fromtimestamp(event["ts"])
        if day in days:
            days[day] += event["raw_bytes"] - event["emitted_bytes"]
    return [(day, agent_output.tokens(size)) for day, size in days.items()]


def columns(days: list[tuple[date, int]]) -> Iterator[Text]:
    """An upright bar for each day, its height in eighths of a line."""
    most = max(1, *(value for _day, value in days))
    for level in reversed(range(HEIGHT)):
        line = Text("  ")
        for _day, value in days:
            filled = round(max(0, value) / most * HEIGHT * 8) - level * 8
            # A day with any saving shows at least a sliver.
            filled = max(filled, 1) if level == 0 and value > 0 else filled
            line.append(" ▁▂▃▄▅▆▇█"[min(8, max(0, filled))] * 3 + " ", style="green")
        yield line
    yield Text("  " + "".join(f"{day.day:>3} " for day, _value in days), style="dim")


def bars(rows: dict[str, dict], title: str) -> Table:
    """What was sent, and what wasn't, as one bar for each row. The biggest saving comes first."""
    table = Table(box=None, padding=(0, 1), header_style="bold", title_justify="left")
    table.add_column(title, no_wrap=True, max_width=24)
    key = Text("█ ", style="yellow") + Text("sent  ", style="default")
    table.add_column(key + Text("░ ", style="green") + Text("saved", style="default"), no_wrap=True)
    for name in ("tokens saved", "runs"):
        table.add_column(name, justify="right", no_wrap=True)
    ordered = sorted(rows.items(), key=lambda row: row[1]["emitted_bytes"] - row[1]["raw_bytes"])
    most = max(1, *(max(row["raw_bytes"], row["emitted_bytes"]) for row in rows.values()))
    for name, row in ordered[:ROWS]:
        saved = row["raw_bytes"] - row["emitted_bytes"]
        sent = max(1, round(row["emitted_bytes"] / most * BAR))
        kept = max(0, round(row["raw_bytes"] / most * BAR) - sent)
        bar = Text("█" * sent, style="yellow") + Text("░" * kept, style="green")
        table.add_row(
            Text(sanitize(name)), bar, short(agent_output.tokens(saved)), str(row["runs"])
        )
    if len(ordered) > ROWS:
        table.add_row(Text(f"and {len(ordered) - ROWS} more", style="dim"))
    return table


def view(events: list[dict], today: date) -> Group:
    data = agent_output.summarize_agent_events(events)
    saved, raw = data["saved_bytes"], max(1, data["raw_bytes"])
    figures = Text()
    for value, words in (
        (f"~{short(agent_output.tokens(saved))}", "tokens saved"),
        (f"{saved / raw:.0%}", "shorter than JSON"),
        (str(data["runs"]), "answers"),
        (str(data["dead_end_hits"]), "dead ends pointed out"),
    ):
        figures.append(value, style="bold green").append(f" {words}    ")
    days = by_day(events, today)
    heading = Text(f"Tokens saved a day, last {DAYS} days", style="bold")
    heading.append(f"  most: {short(max(value for _day, value in days))}", style="dim")
    parts = [figures, Text(), heading, *columns(days), Text(), bars(data["commands"], "Command")]
    parts += [Text(), bars(data["agents"], "Agent"), Text(), Text(HOW, style="dim")]
    return Group(*parts)


class TokensPane(ToolPane):
    DEFAULT_CSS = """
    TokensPane #tokens-box { height: 1fr; }
    """
    BINDINGS = [("f5", "reload", "Read again")]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="tokens-box", classes="panel") as box:
            box.border_title = "What short answers saved"
            yield Static(EMPTY, id="tokens-text", markup=False)

    def on_mount(self) -> None:
        self._seen = ""
        self.action_reload()
        self.set_interval(2, self._watch)

    def _watch(self) -> None:
        if self.is_on_screen and agent_output.log_mark() != self._seen:
            self.action_reload()

    def action_reload(self) -> None:
        self._seen = agent_output.log_mark()
        events = list(agent_output.agent_events())
        shown = view(events, date.today()) if events else EMPTY
        self.query_one("#tokens-text", Static).update(shown)
