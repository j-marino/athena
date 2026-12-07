"""The web tool's page in the TUI."""

import threading
import time
from collections import deque
from urllib.parse import urljoin

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Input, Label, OptionList, Static
from textual.widgets.option_list import Option as ListOption

from athena.core import clipboard, learning, wordlists
from athena.core.findings import KIND_LABELS, Finding
from athena.core.sanitize import sanitize
from athena.core.suggestion import OPEN_URL, Suggestion
from athena.tools.web import scope
from athena.tools.web.client import RequestError, normalise_url
from athena.tools.web.discover import DiscoverError, discover, folder_of
from athena.tools.web.inspect import InspectError, inspect_url
from athena.tui.analysis import describe_finding
from athena.tui.pane import RunSuggestion, ToolPane
from athena.tui.themes import kind_styles
from athena.tui.widgets import ConfirmDialog, Option, OptionsPanel, Toggle

FLUSH_SECONDS = 0.1
IDLE_MESSAGE = (
    "Press u for the address, i to inspect a page, d to look for hidden pages. "
    "Only test sites you're allowed to."
)
SCOPE_QUESTION = (
    "Only test sites you're allowed to, like a CTF's challenge servers or your own. Testing "
    "other sites can be illegal.\n\nAre you allowed to test {host}? Add it to your scope?"
)


class WebPane(ToolPane):
    DEFAULT_CSS = """
    WebPane .url-option { width: 1fr; }
    WebPane #web-url { width: 1fr; }
    WebPane #web-ext { width: 14; }
    WebPane #web-prefix { width: 12; }
    WebPane .option-label { padding-right: 1; }
    WebPane .findings-panel { height: 1fr; }
    WebPane #web-findings { height: 1fr; }
    WebPane .detail-panel { height: 12; }
    WebPane #web-status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        ("u", "edit_url", "Address"),
        ("i", "inspect", "Inspect"),
        ("d", "discover", "Discover"),
        ("w", "wordlist", "Wordlist"),
        ("y", "copy", "Copy"),
        ("b", "browser", "Open"),
        ("s", "scope", "Scope"),
        Binding("x", "stop", "Stop", show=False),
        Binding("o", "learn", "Learn", show=False),
        Binding("escape", "leave_input", "", show=False),
    ]

    def __init__(self, copier=clipboard.copy) -> None:
        super().__init__()
        self._copier = copier
        self._findings: list[Finding] = []
        self._keys: set[tuple[str, str, str]] = set()
        self._pending: deque[Finding] = deque()
        self._timer = None
        self._busy = False
        self._stop = threading.Event()
        self._base = ""
        self._wordlist: str | None = None
        self._progress = ""

    def compose(self) -> ComposeResult:
        with OptionsPanel(title="Site"):
            with Option(classes="url-option"):
                yield Label("Address", classes="option-label")
                yield Input(placeholder="http://challenge.ctf:8080/", id="web-url", compact=True)
            with Option():
                yield Label("Extensions", classes="option-label")
                yield Input(placeholder="php,txt", id="web-ext", compact=True)
            with Option():
                yield Label("Flag prefix", classes="option-label")
                yield Input(placeholder="optional", id="web-prefix", compact=True)
            yield Toggle("Insecure TLS", id="web-insecure")
        with Vertical(classes="panel findings-panel") as panel:
            panel.border_title = "Findings"
            yield DataTable(id="web-findings", cursor_type="row", zebra_stripes=True)
        with VerticalScroll(classes="panel detail-panel") as detail:
            detail.border_title = "Details"
            yield Static("", id="web-detail", markup=False)
        yield Static(IDLE_MESSAGE, id="web-status", markup=False)

    def on_mount(self) -> None:
        table = self.query_one("#web-findings", DataTable)
        table.add_column("Type", key="type")
        table.add_column("Path", key="file")
        table.add_column("Finding", key="finding")
        self.app.theme_changed_signal.subscribe(self, lambda _theme: self._rebuild())
        self._show_selected()

    def on_unmount(self) -> None:
        self._stop.set()

    def receive(self, action: str, payload: str) -> None:
        if action == "inspect":
            self.query_one("#web-url", Input).value = payload
            self.action_inspect()

    # ---- inputs

    def action_edit_url(self) -> None:
        self.query_one("#web-url", Input).focus()
        self._status("Type the address, then Enter to inspect it, or d to look for hidden pages.")

    def action_leave_input(self) -> None:
        self.focus()

    @on(Input.Submitted, "#web-url")
    def _submitted(self, _event: Input.Submitted) -> None:
        self.action_inspect()

    def _url(self) -> str | None:
        text = self.query_one("#web-url", Input).value
        if not text.strip():
            self._status("Enter an address first. Press u.")
            return None
        try:
            return normalise_url(text)
        except RequestError as exc:
            self._status(str(exc))
            return None

    # ---- running

    def action_inspect(self) -> None:
        self._run("inspect")

    def action_discover(self) -> None:
        self._run("discover")

    def _run(self, mode: str) -> None:
        if self._busy:
            self._status("Something is already running. Press x to stop it.")
            return
        url = self._url()
        if url is None:
            return
        try:
            host = scope.host_of(url)
        except scope.ScopeError as exc:
            self._status(str(exc))
            return
        if not scope.in_scope(url):

            def answered(yes: bool | None) -> None:
                if yes:
                    scope.add(host)
                    self._run(mode)
                else:
                    self._status(f"{host} isn't in your scope, so nothing was sent.")

            self.app.push_screen(ConfirmDialog(SCOPE_QUESTION.format(host=host)), answered)
            return
        if mode == "discover":
            try:
                from athena.tools.web.discover import wordlist_for

                wordlist_for(self._wordlist)
            except DiscoverError as exc:
                self._status(str(exc))
                return
        self._findings, self._keys = [], set()
        self.query_one("#web-findings", DataTable).clear()
        self._base = url if mode == "inspect" else folder_of(url)
        self._busy = True
        self._stop = threading.Event()
        self._pending.clear()
        self._timer = self.set_interval(FLUSH_SECONDS, self._flush)
        self.query_one("#web-findings", DataTable).focus()
        prefix = self.query_one("#web-prefix", Input).value
        insecure = self.query_one("#web-insecure", Toggle).value
        extensions = [item.strip() for item in self.query_one("#web-ext", Input).value.split(",")]
        self._status("Inspecting... Press x to stop." if mode == "inspect" else "Starting...")
        self._work(mode, url, prefix, insecure, extensions, self._stop)

    @work(thread=True, group="web")
    def _work(self, mode, url, prefix, insecure, extensions, stop: threading.Event) -> None:
        last = [0.0]

        def progress(done: int, total: int) -> None:
            now = time.monotonic()
            if now - last[0] > 0.25 or done == total:
                last[0] = now
                self._progress = f"{done:,} of {total:,} paths. Press x to stop."

        message = None
        try:
            if mode == "inspect":
                findings = inspect_url(url, prefix, stop, insecure)
            else:
                findings = discover(
                    url,
                    self._wordlist,
                    extensions,
                    stop,
                    insecure,
                    flag_prefix=prefix,
                    progress=progress,
                )
            for finding in findings:
                self._pending.append(finding)
        except (InspectError, DiscoverError, scope.ScopeError) as exc:
            message = str(exc)
        if message is None and stop.is_set():
            message = "Stopped."
        self.app.call_from_thread(self._finish, message)

    def _flush(self) -> None:
        if self._progress:
            self._status(self._progress)
            self._progress = ""
        if not self._pending:
            return
        start = len(self._findings)
        while self._pending:
            finding = self._pending.popleft()
            if finding.key not in self._keys:
                self._keys.add(finding.key)
                self._findings.append(finding)
        if len(self._findings) > start:
            self._add_rows(start)

    def _finish(self, message: str | None) -> None:
        if self._timer is not None:
            self._timer.stop()
            self._timer = None
        self._flush()
        self._busy = False
        clues = sum(finding.kind == "clue" for finding in self._findings)
        flags = sum(finding.kind == "flag" for finding in self._findings)
        self._status(
            sanitize(message) if message else f"Done: {flags} possible flags, {clues} clues."
        )

    def action_stop(self) -> None:
        if self._busy:
            self._stop.set()
            self._status("Stopping...")

    # ---- the table

    def _rebuild(self) -> None:
        self.query_one("#web-findings", DataTable).clear()
        self._add_rows(0)

    def _add_rows(self, start: int) -> None:
        table = self.query_one("#web-findings", DataTable)
        styles = kind_styles(self.app.current_theme)
        for index in range(start, len(self._findings)):
            finding = self._findings[index]
            table.add_row(
                Text(KIND_LABELS[finding.kind], style=styles[finding.kind]),
                Text(sanitize(finding.path)),
                Text(sanitize(finding.title)),
                key=str(index),
            )
        table.sort("type", key=lambda cell: _ORDER.get(cell.plain, 9))
        self._show_selected()

    def _selected(self) -> Finding | None:
        table = self.query_one("#web-findings", DataTable)
        if not table.row_count:
            return None
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        return self._findings[int(key)]

    @on(DataTable.RowHighlighted, "#web-findings")
    def _highlighted(self, _event) -> None:
        self._show_selected()

    def _show_selected(self) -> None:
        finding = self._selected()
        text = describe_finding(finding, set(), "")
        if finding is not None and finding.path.startswith("/"):
            text += "\n\nb opens it in your browser."
        self.query_one("#web-detail", Static).update(text)

    def _status(self, message: str) -> None:
        self.query_one("#web-status", Static).update(message)

    # ---- actions on a finding

    def action_copy(self) -> None:
        finding = self._selected()
        if finding is None:
            self._status("There's nothing to copy yet.")
            return
        text = finding.title if finding.kind == "flag" else "\n".join(finding.commands)
        if not text:
            self._status("This finding has no command to copy.")
            return
        try:
            self._copier(text)
        except clipboard.ClipboardError as exc:
            self._status(str(exc))
        else:
            self._status(
                "Copied." if finding.kind == "flag" else "Commands copied. Check them first."
            )

    def action_browser(self) -> None:
        finding = self._selected()
        url = urljoin(self._base, finding.path) if finding and finding.path.startswith("/") else ""
        if not url and self._base:
            url = self._base
        if not url or not scope.in_scope(url):
            self._status("There's no page in your scope to open.")
            return
        self.post_message(RunSuggestion(Suggestion("web", "", OPEN_URL, url)))
        self._status(f"Opened {sanitize(url)} in your browser.")

    def action_learn(self) -> None:
        from athena.tui.learning_ui import LearnDialog

        finding = self._selected()
        resources = learning.resources_for(finding) if finding else []
        title = "Potential learning resources"
        if not resources:
            resources = learning.resources_for(Finding("", "tip", "web", "Web challenges"))
            title = "Learning web challenges"
        self.app.push_screen(LearnDialog(title, resources), self._open)

    def _open(self, url: str | None) -> None:
        if url:
            self.post_message(RunSuggestion(Suggestion("web", "", OPEN_URL, url)))

    def action_wordlist(self) -> None:
        lists = [item for item in wordlists.installed() if item.category in ("web-content", "api")]
        if not lists:
            self._status("There are no web wordlists yet. Get one on the Wordlists page (g).")
            return
        self.app.push_screen(_WordlistDialog(lists), self._chose_wordlist)

    def _chose_wordlist(self, path: str | None) -> None:
        if path:
            self._wordlist = path
            self._status(f"Discover will use {path}.")

    def action_scope(self) -> None:
        self.app.push_screen(_ScopeDialog())


_ORDER = {
    label: index for index, label in enumerate(("overview", "flag?", "clue", "ran", "limit", "try"))
}


class _WordlistDialog(ModalScreen[str | None]):
    DEFAULT_CSS = """
    _WordlistDialog { align: center middle; }
    _WordlistDialog > Vertical {
        width: 70; height: auto; padding: 0 1; border: round $accent; background: $surface;
    }
    _WordlistDialog OptionList { height: auto; max-height: 16; border: none; }
    """
    BINDINGS = [Binding("escape", "close", "Close")]

    def __init__(self, lists) -> None:
        super().__init__()
        self._lists = lists

    def compose(self) -> ComposeResult:
        with Vertical() as box:
            box.border_title = "Wordlist for Discover"
            yield OptionList(
                *(ListOption(f"{item.category}: {item.path.name}") for item in self._lists),
                markup=False,
            )
            yield Label("Enter chooses it. Esc closes.")

    @on(OptionList.OptionSelected)
    def _chosen(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(str(self._lists[event.option_index].path))

    def action_close(self) -> None:
        self.dismiss(None)


class _ScopeDialog(ModalScreen[None]):
    DEFAULT_CSS = """
    _ScopeDialog { align: center middle; }
    _ScopeDialog > Vertical {
        width: 70; height: auto; padding: 0 1; border: round $accent; background: $surface;
    }
    _ScopeDialog OptionList { height: auto; max-height: 16; border: none; }
    """
    BINDINGS = [Binding("escape", "close", "Close"), Binding("x", "remove", "Remove")]

    def compose(self) -> ComposeResult:
        with Vertical() as box:
            box.border_title = "Your scope"
            yield OptionList(id="hosts", markup=False)
            yield Label(
                "Athena only contacts these hosts. x removes one. Esc closes.\n"
                f"They're kept in {scope.scope_file()}."
            )

    def on_mount(self) -> None:
        self._reload()

    def _reload(self) -> None:
        options = self.query_one("#hosts", OptionList)
        options.clear_options()
        hosts = scope.hosts()
        options.add_options(ListOption(host) for host in hosts or ["(empty)"])
        options.highlighted = 0

    def action_remove(self) -> None:
        options = self.query_one("#hosts", OptionList)
        hosts = scope.hosts()
        if options.highlighted is not None and hosts:
            scope.remove(hosts[options.highlighted])
            self._reload()

    def action_close(self) -> None:
        self.dismiss(None)
