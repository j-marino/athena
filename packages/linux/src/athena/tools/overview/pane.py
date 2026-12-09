"""The Overview page.

It has the same layout as `athena overview --details`: the counts first, then a heading per
section with what needs attention. What's fine is folded away under each section, so the page
opens on what matters, and one key shows the rest.
"""

from rich.console import Group
from textual import work
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.widgets import Collapsible, Static

from athena import __version__
from athena.core import practice
from athena.domains.system.overview import collect, render, rules
from athena.tui.pane import ToolPane


class OverviewPane(ToolPane):
    DEFAULT_CSS = """
    OverviewPane #overview-box { height: 1fr; }
    OverviewPane #overview-sections { height: auto; }
    OverviewPane .overview-part { margin-top: 1; }
    OverviewPane Collapsible { border: none; padding: 0; margin: 0 0 0 2; background: transparent; }
    OverviewPane Collapsible > Contents { padding: 0; }
    """
    BINDINGS = [("f5", "refresh_page", "Check again")]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="overview-box", classes="panel") as box:
            box.border_title = "Your machine"
            yield Static("Reading...", id="overview-output", markup=False)
            yield Vertical(id="overview-sections")

    def on_mount(self) -> None:
        self.action_refresh_page()

    def action_refresh_page(self) -> None:
        self._load()

    @work(thread=True, exclusive=True)
    def _load(self) -> None:
        report = practice.added_to(rules.report(collect.collect(), (), __version__))
        self.app.call_from_thread(self._show, render.build(report))

    async def _show(self, overview: render.Overview) -> None:
        self.query_one("#overview-output", Static).update(Group(*render.summary(overview)))
        body = self.query_one("#overview-sections", Vertical)
        await body.remove_children()
        await body.mount_all(self._parts(overview))

    def _parts(self, overview: render.Overview) -> list:
        parts = []
        for section in overview.sections:
            attention = section.shown(include_ok=False)
            fine = [item for item in section.items if item.status not in render.view.ATTENTION]
            top = [render.heading(section, unicode=True), *render.items(attention, True)]
            parts.append(Static(Group(*top), classes="overview-part", markup=False))
            if fine:
                words = "fine item" if len(fine) == 1 else "fine items"
                inside = Static(Group(*render.items(fine, True)), markup=False)
                parts.append(Collapsible(inside, title=f"{len(fine)} {words}", collapsed=True))
        if overview.practice:
            group = Group(*render.practice(overview, unicode=True))
            parts.append(Static(group, classes="overview-part", markup=False))
        group = Group(*render.footer(overview, details=True, brief=False))
        parts.append(Static(group, classes="overview-part", markup=False))
        return parts
