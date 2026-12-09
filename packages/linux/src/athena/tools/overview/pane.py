"""The Overview page.

It has the same layout as `athena overview --details`, through `athena.tui.report_view`: the
counts first, then a heading per section with what needs attention. What's fine is folded away
under each section, so the page opens on what matters, and one key shows the rest.
"""

from rich.console import Group
from textual import work
from textual.app import ComposeResult
from textual.containers import VerticalScroll

from athena import __version__
from athena.core import practice
from athena.domains.system.overview import collect, render, rules
from athena.tui.pane import ToolPane
from athena.tui.report_view import ReportView


class OverviewPane(ToolPane):
    DEFAULT_CSS = """
    OverviewPane #overview-box { height: 1fr; }
    """
    BINDINGS = [("f5", "refresh_page", "Check again")]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="overview-box", classes="panel") as box:
            box.border_title = "Your machine"
            yield ReportView(id="overview-report", summary_id="overview-output")

    def on_mount(self) -> None:
        self.action_refresh_page()

    def action_refresh_page(self) -> None:
        self._load()

    @work(thread=True, exclusive=True)
    def _load(self) -> None:
        report = practice.added_to(rules.report(collect.collect(), (), __version__))
        self.app.call_from_thread(self._show, render.build(report))

    async def _show(self, overview: render.Overview) -> None:
        after = []
        if overview.practice:
            after.append(Group(*render.practice(overview, unicode=True)))
        after.append(Group(*render.footer(overview, details=True, brief=False)))
        await self.query_one(ReportView).show(overview, after)
