"""The map on the Recon page, shown with `m`, and the network scan, started with `s`.

The map is the same tree as `athena recon map`, from `domains/recon/netmap.py`. Each line is a
`MapRow`: it can take focus, and the panel under the map shows that node's details and findings.
Every line is `Text(...)` from cleaned strings, so nothing a device says is read as markup, and
the mouse can select and copy any of it, as everywhere else on the page (recon-copy.md).

Pressing `s` reads the scope and this machine's interfaces only. If there's one range in the
scope and it's still one this machine is on, a question names it, says what's sent and how long
it takes. Nothing is sent unless the person says yes and types their sudo password, every time. The
scan runs in a worker thread, so the page never freezes, and a finished scan is remembered as from
the CLI.
"""

from rich.text import Text
from textual.actions import SkipAction
from textual.app import App, ComposeResult, SuspendNotSupported
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.widget import Widget

from athena.domains.recon import netmap, network
from athena.safety import probe
from athena.tui.report_view import Selectable, copy_text
from athena.tui.widgets import ConfirmDialog

HINT = "Up and down move through the map. c copies a line and its details."


class MapRow(Selectable, can_focus=True):
    """One line of the map. Focus it to see its details below, or copy it with c."""

    DEFAULT_CSS = """
    MapRow:focus { background: $boost; }
    """
    BINDINGS = [
        Binding("down", "move(1)", "Next line", show=False),
        Binding("up", "move(-1)", "Previous line", show=False),
        Binding("enter", "choose", "Show details", show=False),
        Binding("c", "copy_row", "Copy line and details", show=False),
    ]

    def __init__(self, row: netmap.Row, **kwargs) -> None:
        super().__init__(self._drawn(200, row), **kwargs)
        self.row = row
        self._width = 0

    @staticmethod
    def _drawn(width: int, row: netmap.Row) -> Text:
        return Text("\n").join(netmap.row_lines(row, width))

    def on_resize(self, event) -> None:
        # Wrapped here, not by Textual, so a long line keeps the tree's guides on its left.
        if event.size.width and event.size.width != self._width:
            self._width = event.size.width
            self.update(self._drawn(self._width, self.row))

    def action_move(self, step: int) -> None:
        chain = [w for w in self.screen.focus_chain if isinstance(w, MapRow)]
        if self not in chain:
            raise SkipAction()
        index = chain.index(self) + step
        if not 0 <= index < len(chain):
            raise SkipAction()
        chain[index].focus()

    def _view(self) -> "MapView | None":
        return next((a for a in self.ancestors if isinstance(a, MapView)), None)

    def on_focus(self) -> None:
        if view := self._view():
            view.show_details(self.row.node)

    def action_choose(self) -> None:
        self.on_focus()

    def action_copy_row(self) -> None:
        view = self._view()
        found = view.details_of(self.row.node) if view else []
        copy_text(self, "\n".join([self.row.body.plain, *found]), "the line and its details")


class MapView(Vertical):
    """The tree, then notes and a legend, with a details panel underneath."""

    DEFAULT_CSS = """
    MapView { height: 1fr; }
    MapView #recon-map-rows { height: 1fr; }
    MapView #recon-map-details { height: auto; max-height: 8; border-top: solid $primary; }
    MapView .map-note { margin-top: 1; }
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.graph: dict | None = None

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="recon-map-rows"):
            yield Selectable("Reading...", classes="map-wait")
        with VerticalScroll(id="recon-map-details"):
            yield Selectable(HINT, id="recon-map-detail-text")

    def details_of(self, node: str) -> list[str]:
        return netmap.details(self.graph or {}, node)

    def show_details(self, node: str) -> None:
        lines = self.details_of(node) or ["Nothing more to say about this line."]
        self.query_one("#recon-map-detail-text", Selectable).update(Text("\n".join(lines)))

    async def show(self, graph: dict) -> None:
        """Draw a map. The same map again changes nothing, and focus stays on its node."""
        if graph == self.graph:
            return
        self.graph = graph
        box = self.query_one("#recon-map-rows", VerticalScroll)
        focused = self.screen.focused
        node = focused.row.node if isinstance(focused, MapRow) and focused in box.children else ""
        parts: list[Widget] = [Selectable(netmap.summary(graph), classes="map-summary")]
        parts += [MapRow(row, classes="map-row") for row in netmap.rows(graph, unicode=True)]
        notes = graph.get("notes") or []
        if notes:
            text = "\n".join(f"- {netmap.clean(note, 400)}" for note in notes)
            parts.append(Selectable(Text(text), classes="map-note"))
        legend = Text("\n").join(netmap.legend(unicode=True))
        parts.append(Selectable(legend, classes="map-note"))
        await box.remove_children()
        await box.mount_all(parts)
        if node:
            again = [r for r in box.query(MapRow) if r.row.node == node]
            if again:
                again[0].focus(scroll_visible=False)

    def focus_first(self) -> None:
        rows = list(self.query(MapRow))
        if rows:
            rows[0].focus()


# ---- The network scan, started by `s`.


def ask_scan(page: Widget) -> None:
    page.run_worker(lambda: _read(page), thread=True, exclusive=True, group="network-scan")


def _read(page: Widget) -> None:
    from athena.tools.recon import lan_store

    entries = lan_store.entries()
    local = network.local() if entries else {}
    page.app.call_from_thread(_decide, page, entries, local)


def _decide(page: Widget, entries: list[dict], local: dict) -> None:
    title = "Network scan"
    if not entries:
        page.notify(
            "Your scope is empty, so Athena won't scan anything. If this is your own network, "
            "add its range in a terminal: athena recon network scope add RANGE. Nothing was sent.",
            title=title,
            timeout=15,
        )
        return
    if len(entries) > 1:
        page.notify(
            "Your scope has several ranges. Scan one in a terminal: athena recon network scan "
            "RANGE. Nothing was sent.",
            title=title,
            timeout=15,
        )
        return
    item = entries[0]
    if local.get("failure"):
        page.notify(
            "Couldn't read this machine's network interfaces, so Athena can't check the range "
            "is yours. Nothing was sent.",
            title=title,
        )
        return
    try:
        network.check_range(item["range"], local["interfaces"], item["interface"])
    except network.ScopeRefused as exc:
        page.notify(f"Not scanned. {exc} Nothing was sent.", title=title, timeout=15)
        return
    question = (
        f"{network.what_is_sent(item['range'])}\n\n{network.YOURS}\n\nScan {item['range']} now? "
        "Athena then asks for your sudo password, to know it's you."
    )

    def answered(yes: bool | None) -> None:
        if not yes:
            page.notify("Nothing was sent.", title=title)
            return
        if refused := approve(page.app, item["range"]):
            page.notify(f"{refused} Nothing was sent.", title=title)
            return
        page.notify(f"Scanning {item['range']}...", title=title)
        page.run_worker(
            lambda: _scan(page, item, local), thread=True, exclusive=True, group="network-scan"
        )

    page.app.push_screen(ConfirmDialog(question), answered)


def approve(app: App, scope: str) -> str:
    """Ask for the sudo password in the plain terminal. Empty if it was right, or why not."""
    try:
        with app.suspend():
            return probe.person_refused(f"sudo password to scan {scope} now: ")
    except SuspendNotSupported:
        return "There's no terminal here to ask for your password on."


def _scan(page: Widget, item: dict, local: dict) -> None:
    from athena.tools.recon import lan_scan, lan_store

    try:
        data = lan_scan.scan(item, local, network.RATE, network.LIMIT)
    except lan_scan.Refused as exc:
        page.app.call_from_thread(page.notify, f"{exc} Nothing was sent.", title="Network scan")
        return
    findings, checks = lan_store.judge_and_remember(data, item["range"])
    page.app.call_from_thread(page.show_network, data, findings, checks)
