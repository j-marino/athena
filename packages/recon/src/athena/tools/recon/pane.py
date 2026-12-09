"""The Recon page: four cards over a findings list (docs/recon-plan.md, 8.3).

Each card is filled by its section's own `card()`, through `report.cards`, so a section changes
its card without touching this file. Selecting a card shows only its findings; selecting it again
shows them all. The list has the same layout as `athena recon`, through `athena.tui.report_view`:
counts, then each section's heading and what needs attention, with its INFO items folded. Reading
runs in a worker thread, so the page never freezes. Text from devices and networks is untrusted:
it's shown with `Text(...)` and `markup=False`. Cards and findings can be selected and copied,
by mouse or key, through `athena.tui.report_view` (docs/handoff/recon-copy.md).
"""

from rich.console import Group
from rich.text import Text
from textual import work
from textual.actions import SkipAction
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Grid, VerticalScroll
from textual.message import Message
from textual.widgets import Static

from athena.contract import Check, Finding
from athena.core.sanitize import sanitize
from athena.domains.recon import render, report, section
from athena.domains.recon.sections import DEFAULT, SECTIONS
from athena.tools.recon import bluetooth_page, guide, public_page
from athena.tui.pane import ToolPane
from athena.tui.report_view import COPY_HINT, ReportView, Selectable, copy_text

STATUS = (
    "F5 checks again. Enter on a card shows only its findings. "
    "u: found a USB stick. p: public lookup (asks stat.ripe.net, after you say yes). " + COPY_HINT
)


class ReconCard(Selectable, can_focus=True):
    """One section's card. Enter or a click selects it."""

    BINDINGS = [("enter", "choose", "Choose")]

    class Chosen(Message):
        def __init__(self, name: str) -> None:
            super().__init__()
            self.section = name

    def __init__(self, name: str, title: str) -> None:
        super().__init__("Reading...", id=f"recon-card-{name}", classes="panel")
        self.section = name
        self.border_title = title

    def show(self, card: section.Card) -> None:
        lines = [Text(sanitize(line)) for line in card.lines]
        self.update(Group(*lines, Text(card.state, style="dim")))

    def action_choose(self) -> None:
        self.post_message(self.Chosen(self.section))

    def on_click(self) -> None:
        # A drag that selected text is copying, not choosing.
        if not self.text_selection:
            self.action_choose()


class ReconPane(ToolPane):
    DEFAULT_CSS = """
    ReconPane #recon-cards { grid-size: 2 2; grid-gutter: 0 1; height: auto; }
    ReconPane ReconCard { height: 6; }
    ReconPane ReconCard.chosen { border: round $accent; }
    ReconPane #recon-findings { height: 1fr; }
    ReconPane #recon-status { height: auto; color: $text-muted; }
    """
    BINDINGS = [
        Binding("f5", "refresh_page", "Check again"),
        Binding("u", "found_guide", "Found a USB stick", show=False),
        Binding("p", "public_lookup", "Public lookup", show=False),
        # The Radio card names this key. Names are shown on the page only, never kept.
        Binding("n", "toggle_names", "Nearby names", show=False),
        # The Radio card names this key too. It transmits, so it always asks first.
        Binding("b", "bluetooth_scan", "Bluetooth search", show=False),
        Binding("ctrl+c", "copy_selection", "Copy selected text", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._judged: dict[str, tuple[list[Finding], list[Check]]] = {}
        self._chosen = ""
        self._names = False

    def action_found_guide(self) -> None:
        guide.open_guide(self)

    def action_public_lookup(self) -> None:
        public_page.ask(self)

    def action_bluetooth_scan(self) -> None:
        bluetooth_page.ask(self)

    def action_copy_selection(self) -> None:
        if not (text := self.screen.get_selected_text()):
            raise SkipAction()
        copy_text(self, text, "the selected text")

    def compose(self) -> ComposeResult:
        with Grid(id="recon-cards"):
            for name, module in SECTIONS.items():
                yield ReconCard(name, module.TITLE)
        with VerticalScroll(id="recon-findings", classes="panel") as box:
            box.border_title = "Findings"
            yield ReportView(id="recon-report", summary_id="recon-list")
        yield Static(STATUS, id="recon-status", markup=False)

    def on_mount(self) -> None:
        self.action_refresh_page()
        # A section that's cheap to re-read, like sysfs for USB, sets REFRESH_SECONDS, so a stick
        # plugged in shows at once. Only while this page is open; nothing stays running.
        for name in DEFAULT:
            seconds = getattr(SECTIONS[name], "REFRESH_SECONDS", None)
            if seconds:
                self.set_interval(seconds, lambda name=name: self._reload(name))

    def action_refresh_page(self) -> None:
        self._load()

    def action_toggle_names(self) -> None:
        self._names = not self._names
        self.notify(
            "Showing nearby names on this page. They're never kept."
            if self._names
            else "Nearby names hidden."
        )
        self._load()

    def _options(self) -> dict[str, dict]:
        return {"radio": {"names": True}} if self._names else {}

    @work(thread=True, exclusive=True, group="recon-all")
    def _load(self) -> None:
        judged = report.judge(report.collect(DEFAULT, self._options()))
        self.app.call_from_thread(self._show, judged)

    def _reload(self, name: str) -> None:
        if self.is_on_screen and name in self._judged:
            self._load_one(name)

    @work(thread=True, exclusive=True, group="recon-one")
    def _load_one(self, name: str) -> None:
        judged = report.judge(report.collect((name,), self._options()))
        self.app.call_from_thread(self._show, {**self._judged, **judged})

    def _show(self, judged: dict[str, tuple[list[Finding], list[Check]]]) -> None:
        self._judged = judged
        for card in report.cards(judged):
            self.query_one(f"#recon-card-{card.name}", ReconCard).show(card)
        self._show_findings()

    def on_recon_card_chosen(self, message: ReconCard.Chosen) -> None:
        self._chosen = "" if self._chosen == message.section else message.section
        for card in self.query(ReconCard):
            card.set_class(card.section == self._chosen, "chosen")
        self._show_findings()

    def _show_findings(self) -> None:
        # Mounting the list is async. Queued, so each update lands whole and in order.
        self.call_later(self._fill_findings)

    async def _fill_findings(self) -> None:
        shown = self.query_one(ReportView)
        if self._chosen and self._chosen not in self._judged:
            await shown.message("Not looked at. It only runs when you ask for it.")
            return
        names = [self._chosen] if self._chosen else list(self._judged)
        view = render.build({name: self._judged[name] for name in names if name in self._judged})
        if not view.sections:
            await shown.message("Nothing to show.")
            return
        await shown.show(view)
