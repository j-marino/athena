"""The system tool's page, called Boot time in the sidebar."""

from textual import work
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static

from athena import __version__
from athena.domains.system import boot
from athena.tools.system.render import lines
from athena.tui.pane import ToolPane


class SystemPane(ToolPane):
    DEFAULT_CSS = """
    SystemPane #system-box { height: 1fr; }
    """
    BINDINGS = [("f5", "refresh_page", "Check again")]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="system-box", classes="panel") as box:
            box.border_title = "Your last boot"
            yield Static("Reading...", id="system-output", markup=False)

    def on_mount(self) -> None:
        self.action_refresh_page()

    def action_refresh_page(self) -> None:
        self._load()

    @work(thread=True, exclusive=True)
    def _load(self) -> None:
        # systemd-analyze can take a second or two, which mustn't hold up the page.
        report = boot.report(boot.collect(), __version__)
        text = "\n".join(" " * indent + text for indent, text, _style in lines(report))
        self.app.call_from_thread(self.query_one("#system-output", Static).update, text)
