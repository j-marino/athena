"""The Tokens saved page: what agents were sent, and how much system output that stood in for."""

from collections.abc import Iterator
from datetime import date, timedelta

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static

from athena.core import agent_output
from athena.core.agent_output import token_range
from athena.core.sanitize import sanitize
from athena.tui.pane import ToolPane

DAYS = 14
ROWS = 8
BAR = 24
HEIGHT = 4
EMPTY = (
    "Nothing measured yet.\n\nEach time an agent runs a command with --format agent, Athena notes "
    "how long its answer was, and how much the system commands behind it printed. To tell your "
    "agents about it: athena agent instructions --write AGENTS.md"
)
HOW = (
    "Saved means what the system commands behind an answer printed, less the answer. An agent may "
    "not have run them all, so it's the most it could be. Each command counts up to 30,000 bytes, "
    "about where agents cut output. Answers with no such command have no comparison. Tokens are a "
    "range, at 2.8 to 4 bytes each. Only sizes and command names are kept."
)


def saved_bytes(row: dict) -> int:
    return row["source_bytes"] - row["compared_bytes"]


def by_day(events: list[dict], today: date) -> list[tuple[date, int]]:
    """Bytes saved on each of the last days, with the days nothing was asked."""
    days = {today - timedelta(days=back): 0 for back in reversed(range(DAYS))}
    for event in events:
        day = date.fromtimestamp(event["ts"])
        if day in days and event["source_bytes"]:
            days[day] += event["source_bytes"] - event["emitted_bytes"]
    return list(days.items())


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
    ordered = sorted(rows.items(), key=lambda row: -saved_bytes(row[1]))
    most = max(1, *(max(row["source_bytes"], row["emitted_bytes"]) for row in rows.values()))
    for name, row in ordered[:ROWS]:
        compared = row["compared_runs"]
        sent = max(1, round(row["emitted_bytes"] / most * BAR))
        kept = max(0, round(saved_bytes(row) / most * BAR)) if compared else 0
        bar = Text("█" * sent, style="yellow") + Text("░" * kept, style="green")
        words = token_range(saved_bytes(row)) if compared else "no comparison"
        table.add_row(Text(sanitize(name)), bar, words, str(row["runs"]))
    if len(ordered) > ROWS:
        table.add_row(Text(f"and {len(ordered) - ROWS} more", style="dim"))
    return table


def view(events: list[dict], today: date) -> Group:
    data = agent_output.summarize_agent_events(events)
    figures = Text()
    figures.append(token_range(data["emitted_bytes"]), style="bold").append(" tokens sent in ")
    figures.append(str(data["runs"]), style="bold").append(" answers    ")
    figures.append(str(data["dead_end_hits"]), style="bold").append(" dead ends pointed out\n")
    if data["compared_runs"]:
        figures.append(token_range(data["saved_bytes"]), style="bold green")
        figures.append(" tokens saved at most, in the ")
        figures.append(str(data["compared_runs"]), style="bold").append(" that can be compared")
    else:
        figures.append("No comparison yet: no answer has come from system commands.")
    parts: list = [figures]
    if data["compared_runs"]:
        days = by_day(events, today)
        heading = Text(f"Saved a day, last {DAYS} days", style="bold")
        most = max(value for _day, value in days)
        heading.append(f"  most: {token_range(most)} tokens", style="dim")
        parts += [Text(), heading, *columns(days)]
    parts += [Text(), bars(data["commands"], "Command"), Text(), bars(data["agents"], "Agent")]
    parts += [Text(), Text(HOW, style="dim")]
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
