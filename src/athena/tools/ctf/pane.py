"""The CTF tool's page in the TUI."""

import threading
from collections.abc import Callable, Iterator

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.widgets import DataTable, Input, Label, Static

from athena.core import clipboard
from athena.core.sanitize import sanitize
from athena.tools.ctf.findings import KIND_LABELS, Finding, command_is_available
from athena.tools.ctf.scan import ScanError, analyze_path
from athena.tui.pane import ToolPane
from athena.tui.widgets import Option, OptionsPanel

IDLE_MESSAGE = "Press p to enter a file or folder. Files are only read: never run or extracted."
KIND_STYLES = {
    "flag": "bold green",
    "clue": "yellow",
    "tip": "cyan",
    "summary": "magenta",
    "warning": "dim",
}


class CtfPane(ToolPane):
    DEFAULT_CSS = """
    CtfPane #ctf-path-option { width: 1fr; }
    CtfPane #ctf-path { width: 1fr; }
    CtfPane #ctf-prefix { width: 12; }
    CtfPane #ctf-path-label, CtfPane #ctf-prefix-label { padding-right: 1; }
    CtfPane #ctf-findings-panel { height: 1fr; }
    CtfPane #ctf-findings { height: 1fr; }
    CtfPane #ctf-detail-panel { height: 12; }
    CtfPane #ctf-status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        ("p", "edit_path", "Path"),
        ("f", "edit_prefix", "Flag prefix"),
        ("y", "copy", "Copy"),
        ("x", "stop", "Stop"),
        ("escape", "leave_input", ""),
    ]

    def __init__(
        self,
        analyzer: Callable[..., Iterator[Finding]] = analyze_path,
        copier: Callable[[str], None] = clipboard.copy,
    ) -> None:
        super().__init__()
        self._analyzer = analyzer
        self._copier = copier
        self._findings: list[Finding] = []
        self._scan_active = False
        self._cancel_scan = threading.Event()

    def compose(self) -> ComposeResult:
        with OptionsPanel(title="Challenge", id="ctf-options"):
            with Option(id="ctf-path-option"):
                yield Label("Path", id="ctf-path-label")
                yield Input(placeholder="~/ctf/challenge", id="ctf-path", compact=True)
            with Option():
                yield Label("Flag prefix", id="ctf-prefix-label")
                yield Input(placeholder="optional", id="ctf-prefix", compact=True)
        with Vertical(id="ctf-findings-panel", classes="panel") as panel:
            panel.border_title = "Findings"
            panel.border_subtitle = "suggestions, not certainties"
            yield DataTable(id="ctf-findings", cursor_type="row", zebra_stripes=True)
        with VerticalScroll(id="ctf-detail-panel", classes="panel") as detail:
            detail.border_title = "Details"
            yield Static("", id="ctf-detail", markup=False)
        yield Static(IDLE_MESSAGE, id="ctf-status", markup=False)

    def on_mount(self) -> None:
        table = self.query_one("#ctf-findings", DataTable)
        table.add_column("Type", key="type")
        table.add_column("File", key="file")
        table.add_column("Finding", key="finding")

    def receive(self, action: str, payload: str) -> None:
        if action == "analyze":
            self.query_one("#ctf-path", Input).value = payload
            self._start(payload)

    def action_edit_path(self) -> None:
        self.query_one("#ctf-path", Input).focus()
        self._status("Type a file or folder, then press Enter.")

    def action_edit_prefix(self) -> None:
        self.query_one("#ctf-prefix", Input).focus()
        self._status("Type this competition's flag prefix, like MYCTF, then press Enter.")

    def action_leave_input(self) -> None:
        self.focus()

    @on(Input.Submitted, "#ctf-path, #ctf-prefix")
    def _submitted(self, _event: Input.Submitted) -> None:
        self._start(self.query_one("#ctf-path", Input).value)

    def _start(self, path: str) -> None:
        if self._scan_active:
            self._status("An analysis is already running. Press x to stop it.")
            return
        if not path.strip():
            self._status("Enter a file or folder first.")
            return
        self._scan_active = True
        self._cancel_scan = threading.Event()
        self._findings = []
        self.query_one("#ctf-findings", DataTable).clear()
        self.query_one("#ctf-detail", Static).update("")
        self.query_one("#ctf-findings", DataTable).focus()
        self._status("Reading files...")
        self._scan(path, self.query_one("#ctf-prefix", Input).value, self._cancel_scan)

    @work(thread=True, group="ctf-scan")
    def _scan(self, path: str, prefix: str, cancel: threading.Event) -> None:
        call = self.app.call_from_thread
        try:
            for finding in self._analyzer(path, prefix, cancel):
                call(self._add, finding)
        except ScanError as exc:
            call(self._finish, str(exc))
        else:
            call(self._finish, "Stopped." if cancel.is_set() else None)

    def _add(self, finding: Finding) -> None:
        self._findings.append(finding)
        self._rebuild()

    def _rebuild(self) -> None:
        table = self.query_one("#ctf-findings", DataTable)
        selected = None
        if table.row_count and table.cursor_row > 0:
            selected = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        table.clear()
        for index, finding in sorted(enumerate(self._findings), key=lambda item: item[1].order):
            table.add_row(
                Text(KIND_LABELS[finding.kind], style=KIND_STYLES[finding.kind]),
                Text(sanitize(finding.path)),
                Text(sanitize(finding.title)),
                key=str(index),
            )
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), animate=False)
        self._show_selected()

    def _finish(self, message: str | None) -> None:
        self._scan_active = False
        if message:
            self._status(message)
            return
        flags = sum(finding.kind == "flag" for finding in self._findings)
        clues = sum(finding.kind == "clue" for finding in self._findings)
        self._status(f"Done: {flags} possible flags, {clues} clues. Press y to copy.")

    def _selected(self) -> Finding | None:
        table = self.query_one("#ctf-findings", DataTable)
        if not table.row_count:
            return None
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        return self._findings[int(key)]

    @on(DataTable.RowHighlighted, "#ctf-findings")
    def _highlighted(self, _event: DataTable.RowHighlighted) -> None:
        self._show_selected()

    def _show_selected(self) -> None:
        finding = self._selected()
        self.query_one("#ctf-detail", Static).update(_describe(finding) if finding else "")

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
                "Flag copied."
                if finding.kind == "flag"
                else "Commands copied. Check them before running."
            )

    def action_stop(self) -> None:
        if self._scan_active:
            self._cancel_scan.set()
            self._status("Stopping...")

    def _status(self, message: str) -> None:
        self.query_one("#ctf-status", Static).update(message)


def _describe(finding: Finding) -> str:
    lines = [finding.title]
    if finding.path:
        lines.append(f"File: {finding.path}")
    if finding.detail:
        lines.append(finding.detail)
    if finding.commands:
        lines.append("")
        lines.append("Commands to try yourself:")
        for command in finding.commands:
            missing = "" if command_is_available(command) else "  (not installed)"
            lines.append(f"  $ {command}{missing}")
    return sanitize("\n".join(lines))
