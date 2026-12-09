"""The Overview page."""

from textual import work
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static

from athena import __version__
from athena.core import practice
from athena.domains.system.overview import collect, rules
from athena.domains.system.overview.render import lines
from athena.tui.pane import ToolPane


class OverviewPane(ToolPane):
    DEFAULT_CSS = """
    OverviewPane #overview-box { height: 1fr; }
    """
    BINDINGS = [("f5", "refresh_page", "Check again")]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="overview-box", classes="panel") as box:
            box.border_title = "Your machine"
            yield Static("Reading...", id="overview-output", markup=False)

    def on_mount(self) -> None:
        self.action_refresh_page()

    def action_refresh_page(self) -> None:
        self._load()

    @work(thread=True, exclusive=True)
    def _load(self) -> None:
        report = practice.added_to(rules.report(collect.collect(), (), __version__))
        text = "\n".join(" " * indent + line for indent, line, _style in lines(report, True))
        self.app.call_from_thread(self.query_one("#overview-output", Static).update, text)
