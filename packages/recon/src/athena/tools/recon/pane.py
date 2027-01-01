"""The Recon page: four cards over a findings list or a map (docs/recon-plan.md, 8.3).

Each card is filled by its section's own `card()`, through `report.cards`, so a section changes
its card without touching this file. Selecting a card shows only its findings; selecting it again
shows them all. The list has the same layout as `athena recon`, through `athena.tui.report_view`:
counts, then each section's heading and what needs attention, with its INFO items folded. `m`
swaps the list for the map, the same tree as `athena recon map` (docs/handoff/recon-map.md).

Each section is read in its own worker thread, so the page never freezes and a slow section,
like Radio asking BlueZ, never holds back another's card. Every read has a ticket: a result
older than one already shown is dropped, and so is a result that lands after the page has
gone. Text from devices and networks is untrusted: it's shown with `Text(...)` and
`markup=False`. Cards, findings and the map can be selected and copied, by mouse or key, through
`athena.tui.report_view` (docs/handoff/recon-copy.md).
"""

from functools import partial

from rich.console import Group
from rich.text import Text
from textual.actions import SkipAction
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Grid, VerticalScroll
from textual.message import Message
from textual.widgets import Static
from textual.worker import get_current_worker

from athena.contract import Check, Finding
from athena.core.sanitize import sanitize
from athena.domains.recon import netmap, render, report, section
from athena.domains.recon.sections import DEFAULT, NOT_ON_PAGE, SECTIONS
from athena.tools.recon import bluetooth_page, guide, map_page, public_page
from athena.tui.pane import ToolPane
from athena.tui.report_view import COPY_HINT, ReportView, Selectable, copy_text

STATUS = (
    "F5 checks again. Enter on a card shows only its findings. m: map. s: scan your network. "
    "b: Bluetooth search. p: public lookup (asks stat.ripe.net). u: found a USB stick. Scans "
    "and lookups ask first. " + COPY_HINT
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
        self._card: section.Card | None = None
        self._extra: tuple[str, ...] = ()

    def show(self, card: section.Card | None = None, extra: tuple[str, ...] | None = None) -> None:
        """Show the section's card, with the page's own lines under it, like the memory's."""
        self._card = card if card is not None else self._card
        self._extra = tuple(extra) if extra is not None else self._extra
        if self._card is None:
            return
        lines = [Text(sanitize(line)) for line in (*self._card.lines, *self._extra)]
        self.update(Group(*lines, Text(self._card.state, style="dim")))

    def action_choose(self) -> None:
        self.post_message(self.Chosen(self.section))

    def on_click(self) -> None:
        # A drag that selected text is copying, not choosing.
        if not self.text_selection:
            self.action_choose()


class ReconPane(ToolPane):
    DEFAULT_CSS = """
    ReconPane #recon-cards { grid-size: 2 2; grid-gutter: 0 1; grid-rows: auto; height: auto; }
    ReconPane ReconCard { height: auto; min-height: 6; }
    ReconPane ReconCard.chosen { border: round $accent; }
    ReconPane #recon-findings { height: 1fr; }
    ReconPane #recon-map { height: 1fr; display: none; }
    ReconPane.mapped #recon-findings { display: none; }
    ReconPane.mapped #recon-cards { display: none; }
    ReconPane.mapped #recon-map { display: block; }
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
        # The status line and the Connections card name these two.
        Binding("m", "toggle_map", "Map", show=False),
        Binding("s", "network_scan", "Scan your network", show=False),
        Binding("ctrl+c", "copy_selection", "Copy selected text", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._judged: dict[str, tuple[list[Finding], list[Check]]] = {}
        self._data: dict[str, dict] = {}
        self._asked: dict[str, int] = {}
        self._landed: dict[str, int] = {}
        self._chosen = ""
        self._names = False
        # The last network scan made on this page: its data, findings and checks. Memory only.
        self._network: tuple[dict, list[Finding], list[Check]] | None = None
        self._map: dict | None = None

    def action_found_guide(self) -> None:
        guide.open_guide(self)

    def action_public_lookup(self) -> None:
        public_page.ask(self)

    def action_bluetooth_scan(self) -> None:
        bluetooth_page.ask(self)

    def action_network_scan(self) -> None:
        map_page.ask_scan(self)

    def action_toggle_map(self) -> None:
        self.toggle_class("mapped")
        if self.has_class("mapped"):
            self._load_map()
            self.query_one(map_page.MapView).focus_first()
        else:
            self.focus()

    def action_copy_selection(self) -> None:
        if not (text := self.screen.get_selected_text()):
            raise SkipAction()
        copy_text(self, text, "the selected text")

    def compose(self) -> ComposeResult:
        with Grid(id="recon-cards"):
            for name, module in SECTIONS.items():
                if name not in NOT_ON_PAGE:
                    yield ReconCard(name, module.TITLE)
        with VerticalScroll(id="recon-findings", classes="panel") as box:
            box.border_title = "Findings"
            yield ReportView(id="recon-report", summary_id="recon-list")
        with map_page.MapView(id="recon-map", classes="panel") as shown:
            shown.border_title = "Map"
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

    # ---- Reading, one worker per section.

    def _load(self) -> None:
        for name in DEFAULT:
            self._load_one(name)

    def _reload(self, name: str) -> None:
        if self.is_on_screen and name in self._judged:
            self._load_one(name)

    def _load_one(self, name: str) -> None:
        ticket = self._asked[name] = self._asked.get(name, 0) + 1
        self.run_worker(
            partial(self._read, name, ticket, self._options()),
            thread=True,
            exclusive=True,
            group=f"recon-{name}",
        )

    def _read(self, name: str, ticket: int, options: dict) -> None:
        snapshot = report.collect((name,), options)
        data = snapshot["sections"].get(name)
        if data is None:
            return
        judged = report.judge({**snapshot, "sections": {name: data}})
        if get_current_worker().is_cancelled or name not in judged:
            return
        self.app.call_from_thread(self._landed_one, name, ticket, judged[name], data)

    def _landed_one(self, name: str, ticket: int, judged: tuple, data: dict) -> None:
        # A newer read already showed, or the page is closing: this one is stale.
        if ticket < self._landed.get(name, 0) or not self._alive():
            return
        self._landed[name] = ticket
        self._show({name: judged}, {name: data})

    def _alive(self) -> bool:
        return self.is_attached and bool(self.query(ReconCard)) and bool(self.query(ReportView))

    def _show(
        self,
        judged: dict[str, tuple[list[Finding], list[Check]]],
        data: dict[str, dict] | None = None,
    ) -> None:
        """Add sections to the page, keeping the others as they are. The Bluetooth search and
        the public lookup call this too."""
        if not self._alive():
            return
        self._judged = {**self._judged, **judged}
        self._data = {**self._data, **(data or {})}
        cards = {card.section: card for card in self.query(ReconCard)}
        for card in report.cards(self._judged):
            # Sections read now, and ones that are only read when asked for, like Public.
            fresh = card.name in judged or card.name not in DEFAULT
            if fresh and card.name in cards:
                cards[card.name].show(card)
        self._show_findings()
        if {"connections", "radio"} & set(judged):
            self._load_map()

    def show_network(self, data: dict, findings: list[Finding], checks: list[Check]) -> None:
        """A network scan from `s` finished: keep it on this page, and draw it."""
        if not self._alive():
            return
        self._network = (data, findings, checks)
        remembered = "" if data.get("stopped") else " It was remembered."
        self.notify(f"Done. Scanned {data.get('range', '')}.{remembered}", title="Network scan")
        self._show_findings()
        self._load_map()

    def on_recon_card_chosen(self, message: ReconCard.Chosen) -> None:
        self._chosen = "" if self._chosen == message.section else message.section
        for card in self.query(ReconCard):
            card.set_class(card.section == self._chosen, "chosen")
        if self.has_class("mapped"):
            self.action_toggle_map()
        self._show_findings()

    def _show_findings(self) -> None:
        # Mounting the list is async. Queued, so each update lands whole and in order.
        self.call_later(self._fill_findings)

    async def _fill_findings(self) -> None:
        if not self._alive():
            return
        shown = self.query_one(ReportView)
        if self._chosen and self._chosen not in self._judged:
            if self._chosen in DEFAULT:
                return  # Still reading. Its card says so.
            await shown.message("Not looked at. It only runs when you ask for it.")
            return
        names = [self._chosen] if self._chosen else list(DEFAULT)
        names += [n for n in self._judged if n not in names and not self._chosen]
        # The whole list waits for every section it shows, so its counts never jump about.
        if any(name not in self._judged for name in names):
            return
        judged = {name: self._judged[name] for name in SECTIONS if name in names}
        extra = {}
        if self._network is not None and not self._chosen:
            judged["network"] = self._network[1:]
            extra["network"] = "Your network"
        view = render.build(judged, extra)
        if not view.sections:
            await shown.message("Nothing to show.")
            return
        await shown.show(view)

    # ---- The map, and the cards' own lines.

    def _load_map(self) -> None:
        if not {"connections", "radio"} <= set(self._data):
            return
        scan = self._network
        self.run_worker(
            partial(
                self._read_map,
                self._names,
                scan[0] if scan else None,
                scan[1] if scan else [],
                self._data["radio"],
                self._data["connections"],
            ),
            thread=True,
            exclusive=True,
            group="recon-map",
        )

    def _read_map(self, names, scan, findings, radio_data, connections_data) -> None:
        from athena.tools.recon import lan_store, map_data

        graph = map_data.read(
            names=names,
            network_scan=scan,
            network_findings=findings,
            radio_data=radio_data,
            connections_data=connections_data,
            hints=netmap.PAGE_HINTS,
        )
        lines = _card_lines(graph, bool(lan_store.ranges()))
        if not get_current_worker().is_cancelled:
            self.app.call_from_thread(self._show_map, graph, lines)

    def _show_map(self, graph: dict, lines: dict[str, tuple[str, ...]]) -> None:
        if not self._alive():
            return
        self._map = graph
        cards = {card.section: card for card in self.query(ReconCard)}
        for name, extra in lines.items():
            if name in cards:
                cards[name].show(extra=extra)
        self.call_later(self._draw_map, graph)

    async def _draw_map(self, graph: dict) -> None:
        if not self._alive():
            return
        shown = self.query_one(map_page.MapView)
        await shown.show(graph)
        # Opened before the map was ready: move into it once it is.
        if self.has_class("mapped") and self.screen.focused is self:
            shown.focus_first()


def _card_lines(graph: dict, scoped: bool) -> dict[str, tuple[str, ...]]:
    """One line each on the Connections and Radio cards: the home network, and the memory."""
    nodes = graph.get("nodes", [])
    devices = [n for n in nodes if n["type"] == "device"]
    marks = sum(len(n["marks"]) for n in nodes if n["type"] in ("device", "router"))
    source = graph.get("sources", {}).get("network")
    if not scoped:
        home = "Network: no scope yet. m: map"
    elif source == "scan":
        home = f"Network: {len(devices)} devices" + (f", {marks} to look at" if marks else "")
    elif source == "memory":
        home = f"Network: {len(devices)} remembered. s: scan"
    else:
        home = "Network: not scanned. s: scan"
    adapter = next((n for n in nodes if n["type"] == "adapter"), {"facts": []})
    remembering = next((f for f in adapter["facts"] if f.startswith("remembering")), None)
    memory = (
        netmap.clean(remembering, 60).replace("remembering", "Remembering:", 1)
        if remembering
        else "Bluetooth memory: off"
    )
    return {"connections": (home,), "radio": (memory,)}
