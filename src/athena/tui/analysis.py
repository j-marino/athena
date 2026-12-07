"""A page for tools that read challenge files: path box, findings, notes, saving and loading."""

import threading
from collections import deque
from collections.abc import Callable, Iterator
from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.widgets import DataTable, Input, Label, OptionList, Static

from athena.core import clipboard, isolated, progress
from athena.core.findings import KIND_LABELS, KIND_ORDER, Finding, command_is_available
from athena.core.paths import match_label
from athena.core.progress import Progress, ProgressError
from athena.core.sanitize import sanitize
from athena.tui.pane import ToolPane
from athena.tui.widgets import ConfirmDialog, Option, OptionsPanel, PathInput, PromptDialog

KIND_STYLES = {
    "flag": "bold green",
    "clue": "yellow",
    "tip": "cyan",
    "summary": "magenta",
    "warning": "dim",
}
DONE_MARK = "✓ "
# How often findings from a running scan are shown. Batching keeps the screen responsive.
FLUSH_SECONDS = 0.1
_KIND_BY_LABEL = {label: kind for kind, label in KIND_LABELS.items()}


class AnalysisError(Exception):
    """The path can't be analysed."""


class AnalysisPane(ToolPane):
    DEFAULT_CSS = """
    AnalysisPane .path-option { width: 1fr; }
    AnalysisPane .path-input { width: 1fr; }
    AnalysisPane .prefix-input { width: 12; }
    AnalysisPane .option-label { padding-right: 1; }
    AnalysisPane .path-matches {
        height: auto; max-height: 8; display: none; border: round $primary; padding: 0 1;
    }
    AnalysisPane .findings-panel { height: 1fr; }
    AnalysisPane .findings { height: 1fr; }
    AnalysisPane .detail-panel { height: 12; }
    AnalysisPane .analysis-status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        ("p", "edit_path", "Path"),
        ("y", "copy", "Copy"),
        ("d", "toggle_done", "Done"),
        ("n", "add_note", "Note"),
        ("s", "save", "Save"),
        ("l", "load", "Load"),
        ("x", "stop", "Stop"),
        ("escape", "leave_input", ""),
    ]

    # Set by each tool's page.
    TOOL_NAME = ""
    PANEL_TITLE = "File"
    PLACEHOLDER = "~/ctf/challenge"
    IDLE_MESSAGE = "Press p to enter a path. Files are only read: never run or extracted."
    HAS_FLAG_PREFIX = False
    ERRORS: tuple[type[Exception], ...] = (AnalysisError,)

    def __init__(
        self,
        analyzer: Callable[..., Iterator[Finding]],
        copier: Callable[[str], None] = clipboard.copy,
    ) -> None:
        super().__init__()
        self._analyzer = analyzer
        self._copier = copier
        self._findings: list[Finding] = []
        self._done: set[tuple[str, str, str]] = set()
        self._notes = ""
        self._progress_file: Path | None = None
        self._scan_active = False
        self._cancel_scan = threading.Event()
        # The scan thread fills this and the UI thread empties it, so scans never wait on drawing.
        self._pending: deque[Finding] = deque()
        self._flush_timer = None

    def _part_id(self, name: str) -> str:
        return f"{self.TOOL_NAME}-{name}"

    def _part(self, name: str, kind):
        return self.query_one(f"#{self._part_id(name)}", kind)

    def compose(self) -> ComposeResult:
        with OptionsPanel(title=self.PANEL_TITLE, id=self._part_id("options")):
            with Option(classes="path-option"):
                yield Label("Path", classes="option-label")
                yield PathInput(
                    placeholder=self.PLACEHOLDER,
                    id=self._part_id("path"),
                    classes="path-input",
                    compact=True,
                )
            if self.HAS_FLAG_PREFIX:
                with Option():
                    yield Label("Flag prefix", classes="option-label")
                    yield Input(
                        placeholder="optional",
                        id=self._part_id("prefix"),
                        classes="prefix-input",
                        compact=True,
                    )
        matches = OptionList(id=self._part_id("matches"), classes="path-matches", markup=False)
        matches.border_title = "Matches: Tab moves through them"
        yield matches
        with Vertical(classes="panel findings-panel") as panel:
            panel.border_title = "Findings"
            yield DataTable(
                id=self._part_id("findings"),
                classes="findings",
                cursor_type="row",
                zebra_stripes=True,
            )
        with VerticalScroll(classes="panel detail-panel") as detail:
            detail.border_title = "Details"
            yield Static("", id=self._part_id("detail"), markup=False)
        yield Static(
            self.IDLE_MESSAGE, id=self._part_id("status"), classes="analysis-status", markup=False
        )

    def on_mount(self) -> None:
        table = self._part("findings", DataTable)
        table.add_column("Type", key="type")
        table.add_column("File", key="file")
        table.add_column("Finding", key="finding")

    def on_unmount(self) -> None:
        # Ends a running analysis process when the page or app closes.
        self._cancel_scan.set()

    def receive(self, action: str, payload: str) -> None:
        if action == "analyze":
            self._part("path", PathInput).value = payload
            self._start(payload)
        elif action == "load":
            self._load_from(payload)

    # ---- path box

    def action_edit_path(self) -> None:
        self._part("path", PathInput).focus()
        self._status("Type a path, then press Enter. Tab completes it, like in a terminal.")

    def action_leave_input(self) -> None:
        self._hide_matches()
        self.focus()

    @on(PathInput.Matches)
    def _path_matches(self, event: PathInput.Matches) -> None:
        event.stop()
        listing = self._part("matches", OptionList)
        listing.clear_options()
        listing.add_options([match_label(match) for match in event.matches])
        listing.display = bool(event.matches)
        if event.index is not None:
            listing.highlighted = event.index
        if not event.matches and not event.path_input.value:
            self._status("Type a path, then press Enter.")

    @on(OptionList.OptionSelected, ".path-matches")
    def _match_chosen(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        self._part("path", PathInput).choose(event.option_index)
        self._hide_matches()

    @on(Input.Changed)
    def _input_changed(self, event: Input.Changed) -> None:
        if isinstance(event.input, PathInput) and not event.input.is_completing:
            self._hide_matches()

    def _hide_matches(self) -> None:
        self._part("matches", OptionList).display = False

    @on(Input.Submitted)
    def _submitted(self, _event: Input.Submitted) -> None:
        self._hide_matches()
        self._start(self._part("path", PathInput).value)

    def _flag_prefix(self) -> str:
        return self._part("prefix", Input).value if self.HAS_FLAG_PREFIX else ""

    # ---- analysis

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
        self._part("findings", DataTable).clear()
        self._part("detail", Static).update("")
        self._part("findings", DataTable).focus()
        self._status("Reading files...")
        self._pending.clear()
        self._flush_timer = self.set_interval(FLUSH_SECONDS, self._flush)
        self._scan(path, self._flag_prefix(), self._cancel_scan)

    @work(thread=True, group="analysis-scan")
    def _scan(self, path: str, prefix: str, cancel: threading.Event) -> None:
        call = self.app.call_from_thread
        # The real analyzers run in their own process so they can't freeze the screen.
        # Ones that can't be sent there, like test doubles, run in this thread.
        if isolated.can_isolate(self._analyzer):
            findings = isolated.stream(self._analyzer, path, prefix, stop=cancel)
        else:
            findings = self._analyzer(path, prefix, cancel)
        try:
            for finding in findings:
                self._pending.append(finding)
        except (*self.ERRORS, isolated.IsolationError) as exc:
            call(self._finish, str(exc))
        else:
            call(self._finish, "Stopped." if cancel.is_set() else None)

    def _flush(self) -> None:
        if not self._pending:
            return
        start = len(self._findings)
        while self._pending:
            self._findings.append(self._pending.popleft())
        self._show_rows(start)

    def _rebuild(self) -> None:
        self._show_rows(0)

    def _show_rows(self, start: int) -> None:
        """Add the findings from start onwards, redrawing everything when start is 0.

        Only new rows are added and then sorted, since rebuilding a large table is slow.
        """
        table = self._part("findings", DataTable)
        selected = None
        if table.row_count and table.cursor_row > 0:
            selected = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        if start == 0:
            table.clear()
        for index in range(start, len(self._findings)):
            finding = self._findings[index]
            table.add_row(
                self._type_cell(finding),
                Text(sanitize(finding.path)),
                Text(sanitize(finding.title)),
                key=str(index),
            )
        table.sort("type", "file", key=_row_order)
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), animate=False)
        self._show_selected()

    def _type_cell(self, finding: Finding) -> Text:
        mark = DONE_MARK if finding.key in self._done else ""
        return Text(mark + KIND_LABELS[finding.kind], style=KIND_STYLES[finding.kind])

    def _finish(self, message: str | None) -> None:
        if self._flush_timer is not None:
            self._flush_timer.stop()
            self._flush_timer = None
        self._flush()
        self._scan_active = False
        if message:
            self._status(message)
            return
        flags = sum(finding.kind == "flag" for finding in self._findings)
        clues = sum(finding.kind == "clue" for finding in self._findings)
        self._status(f"Done: {flags} possible flags, {clues} clues. Press y to copy, s to save.")

    def _selected(self) -> Finding | None:
        table = self._part("findings", DataTable)
        if not table.row_count:
            return None
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        return self._findings[int(key)]

    @on(DataTable.RowHighlighted)
    def _highlighted(self, _event: DataTable.RowHighlighted) -> None:
        self._show_selected()

    def _show_selected(self) -> None:
        finding = self._selected()
        self._part("detail", Static).update(_describe(finding, self._done, self._notes))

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
            is_flag = finding.kind == "flag"
            self._status("Flag copied." if is_flag else "Commands copied. Check them first.")

    def action_stop(self) -> None:
        if self._scan_active:
            self._cancel_scan.set()
            self._status("Stopping...")

    # ---- progress

    def action_toggle_done(self) -> None:
        finding = self._selected()
        if finding is None:
            self._status("There's nothing to mark yet.")
            return
        self._done ^= {finding.key}
        table = self._part("findings", DataTable)
        row = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
        table.update_cell(row, "type", self._type_cell(finding))
        self._show_selected()

    def action_add_note(self) -> None:
        self.app.push_screen(PromptDialog("Add a note:"), self._add_note)

    def _add_note(self, note: str | None) -> None:
        if note:
            self._notes = f"{self._notes}\n- {sanitize(note)}".strip()
            self._show_selected()
            self._status("Note added. Press s to save.")

    def _current_progress(self) -> Progress:
        return Progress(
            self.TOOL_NAME,
            self._part("path", PathInput).value,
            self._flag_prefix(),
            list(self._findings),
            set(self._done),
            self._notes,
        )

    def action_save(self) -> None:
        if self._scan_active:
            self._status("Wait for the analysis to finish, or press x, before saving.")
            return
        default = self._progress_file or progress.default_progress_file(
            self.TOOL_NAME, self._part("path", PathInput).value
        )
        self.app.push_screen(
            PromptDialog("Save progress to this Markdown file:", str(default), path=True),
            self._save_to,
        )

    def _save_to(self, answer: str | None) -> None:
        if not answer:
            return
        file = Path(answer).expanduser()
        if file.exists() and file != self._progress_file:
            self.app.push_screen(
                ConfirmDialog(f"Replace {sanitize(str(file))}?"),
                lambda yes: self._write(file) if yes else None,
            )
            return
        self._write(file)

    def _write(self, file: Path) -> None:
        try:
            progress.save(self._current_progress(), file)
        except ProgressError as exc:
            self._status(str(exc))
            return
        self._progress_file = file
        self._status(f"Saved to {sanitize(str(file))}")

    def action_load(self) -> None:
        if self._scan_active:
            self._status("Wait for the analysis to finish, or press x, before loading.")
            return
        default = self._progress_file or progress.default_progress_file(self.TOOL_NAME, "x").parent
        self.app.push_screen(
            PromptDialog(
                "Load progress from this Markdown file. Tab completes:",
                str(default) + ("" if self._progress_file else "/"),
                path=True,
            ),
            lambda answer: self._load_from(answer) if answer else None,
        )

    def _load_from(self, answer: str) -> None:
        file = Path(answer).expanduser()
        try:
            loaded = progress.load(file, self.TOOL_NAME)
        except ProgressError as exc:
            self._status(str(exc))
            return
        self._findings = loaded.findings
        self._done = loaded.done
        self._notes = loaded.notes
        self._progress_file = file
        self._part("path", PathInput).value = loaded.path
        if self.HAS_FLAG_PREFIX:
            self._part("prefix", Input).value = loaded.flag_prefix
        self._part("findings", DataTable).clear()
        self._rebuild()
        self._part("findings", DataTable).focus()
        self._status(
            f"Loaded {len(loaded.findings)} findings. Check any commands from a file before use."
        )

    def _status(self, message: str) -> None:
        self._part("status", Static).update(message)


def _row_order(cells: tuple[Text, Text]) -> tuple[int, str]:
    """The same order as Finding.order, read back from a row's type and file cells."""
    kind, path = cells
    return KIND_ORDER[_KIND_BY_LABEL[kind.plain.removeprefix(DONE_MARK)]], path.plain


def _describe(finding: Finding | None, done: set, notes: str) -> str:
    lines: list[str] = []
    if finding is not None:
        lines.append(finding.title)
        if finding.key in done:
            lines.append("Marked as done.")
        if finding.path:
            lines.append(f"File: {finding.path}")
        if finding.detail:
            lines.append(finding.detail)
        if finding.commands:
            lines += ["", "Commands to try yourself:"]
            for command in finding.commands:
                missing = "" if command_is_available(command) else "  (not installed)"
                lines.append(f"  $ {command}{missing}")
    if notes:
        lines += ["", "Your notes:", notes]
    return sanitize("\n".join(lines))
