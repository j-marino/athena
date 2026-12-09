"""A page for tools that read challenge files: path box, findings, notes, saving and loading."""

import inspect
import threading
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.widgets import DataTable, Input, Label, OptionList, Static

from athena.core import (
    browser,
    clipboard,
    history,
    isolated,
    learning,
    parts,
    ranking,
    recipe_scan,
    recipes,
)
from athena.core.findings import (
    KIND_LABELS,
    KIND_ORDER,
    SKIPPED_FOLDERS,
    Finding,
    command_is_available,
    is_skipped_subfolders,
    only_child,
)
from athena.core.paths import match_label
from athena.core.sanitize import sanitize
from athena.core.suggestion import OPEN_URL, Suggestion
from athena.tui.pane import RunSuggestion, ToolPane
from athena.tui.themes import kind_styles
from athena.tui.widgets import (
    ConfirmDialog,
    Option,
    OptionsPanel,
    PathInput,
    PromptDialog,
    Toggle,
)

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
        # These aren't in the footer, to leave room for Quit. The status line and details say them.
        Binding("x", "stop", "Stop", show=False),
        Binding("c", "copy_path", "Copy path", show=False),
        Binding("R", "toggle_recursive", "Recursive", show=False),
        Binding("o,question_mark", "learn", "Learn", show=False),
        Binding("f5,ctrl+r", "refresh", "Rescan", show=False),
        Binding("v", "view_file", "View", show=False),
        Binding("w", "writeup", "Write-up", show=False),
        Binding("a", "open_files", "Saved files", show=False),
        ("r", "recipes", "Recipes"),
        ("h", "history", "History"),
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
        analyzer: Callable[..., Iterator[Finding]] | None,
        copier: Callable[[str], None] = clipboard.copy,
        run_recipes: bool = True,
    ) -> None:
        super().__init__()
        # Athena's own checks, if the page has any. The section's recipes run alongside them.
        self._analyzer = analyzer
        self._run_recipes = run_recipes
        self._copier = copier
        self._image_opener = browser.open_image
        self._folder_opener = browser.open_folder
        self._keys: set[tuple[str, str, str]] = set()
        self._scan_root: Path | None = None
        # The cache: what the last scan covered, so toggling Recursive continues it instead.
        self._scanned_prefix = ""
        self._subfolders_done = False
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
            yield Toggle("Recursive (R)", id=self._part_id("recursive"))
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
        # The kinds' colours come from the theme, so redraw them when it changes.
        self.app.theme_changed_signal.subscribe(self, lambda _theme: self._rebuild())

    def on_unmount(self) -> None:
        # Ends a running analysis and its recipes when the page or app closes.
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
        self._findings = []
        self._keys = set()
        self._part("findings", DataTable).clear()
        self._part("detail", Static).update("")
        self._part("findings", DataTable).focus()
        self._begin("Reading files... Press x to stop. F5 rescans later.")
        self._scan_root = Path(path.strip()).expanduser()
        self._scanned_prefix = self._flag_prefix()
        if not self._recursive() and self._scan_root.is_dir() and only_child(self._scan_root):
            # Everything is in one subfolder, so scan it, and show that Recursive is on.
            self._part("recursive", Toggle).value = True
        recursive = self._recursive()
        self._subfolders_done = recursive
        self._scan(path, self._flag_prefix(), self._cancel_scan, recursive)

    def _begin(self, message: str) -> None:
        self._scan_active = True
        self._cancel_scan = threading.Event()
        self._status(message)
        self._pending.clear()
        self._flush_timer = self.set_interval(FLUSH_SECONDS, self._flush)

    @work(thread=True, group="analysis-scan")
    def _scan(self, path: str, prefix: str, cancel: threading.Event, recursive: bool) -> None:
        self.app.call_from_thread(self._finish, self._scan_one(path, prefix, cancel, recursive))

    @work(thread=True, group="analysis-scan")
    def _scan_subfolders(self, root: Path, prefix: str, cancel: threading.Event) -> None:
        """Continue a scan that left out subfolders, without reading the top folder again."""
        message = None
        for folder in _subfolders(root):
            if cancel.is_set():
                break
            message = self._scan_one(str(folder), prefix, cancel, True, under=folder.name)
        if not cancel.is_set():
            self.app.call_from_thread(self._subfolders_finished)
        self.app.call_from_thread(
            self._finish, message or ("Stopped." if cancel.is_set() else None)
        )

    def _subfolders_finished(self) -> None:
        self._subfolders_done = True
        self._flush()
        self._rebuild()  # Drops the "subfolders weren't scanned" tip, now they have been.

    def _scan_one(
        self, path: str, prefix: str, cancel: threading.Event, recursive: bool, under: str = ""
    ) -> str | None:
        """Run the checks and recipes on one path. Returns a message to show, if any.

        under is a subfolder's name, added to the front of each finding's path, for findings
        from a subfolder that belong to a scan of its parent.
        """
        queue = self._pending if not under else _Prefixed(self._pending, under)
        recipe_errors: list[str] = []
        recipe_thread = None
        if self._run_recipes:
            recipe_thread = threading.Thread(
                target=self._scan_recipes,
                args=(path, prefix, cancel, recursive, recipe_errors, queue),
                name=f"{self.TOOL_NAME}-recipes",
                daemon=True,
            )
            recipe_thread.start()
        message = None
        try:
            if self._analyzer is not None:
                for finding in self._analyzer_findings(path, prefix, cancel, recursive):
                    queue.append(finding)
        except (*self.ERRORS, isolated.IsolationError) as exc:
            message = str(exc)
        if recipe_thread is not None:
            recipe_thread.join()
        if message is None and recipe_errors and self._analyzer is None:
            message = recipe_errors[0]
        if message is None and cancel.is_set():
            message = "Stopped."
        return message

    def _analyzer_findings(self, path: str, prefix: str, cancel: threading.Event, recursive: bool):
        # The real analyzers run in their own process so they can't freeze the screen.
        # Ones that can't be sent there, like test doubles, run in this thread.
        options = {"recursive": recursive}
        if self._run_recipes:
            # Checks the section's recipes will do instead, faster, like the large-file flag search.
            options["delegate"] = recipe_scan.delegated(self.TOOL_NAME)
            if "sandboxed" in inspect.signature(self._analyzer).parameters:
                options["sandboxed"] = True
        if isolated.can_isolate(self._analyzer):
            return isolated.stream(self._analyzer, path, prefix, stop=cancel, **options)
        return self._analyzer(path, prefix, cancel, **options)

    def _scan_recipes(
        self,
        path: str,
        prefix: str,
        cancel: threading.Event,
        recursive: bool,
        errors: list[str],
        queue=None,
    ) -> None:
        queue = self._pending if queue is None else queue
        try:
            for finding in recipe_scan.scan(self.TOOL_NAME, path, prefix, cancel, recursive):
                queue.append(finding)
        except recipe_scan.RecipeScanError as exc:
            errors.append(str(exc))
        # Recipes are user files and outside tools, so any failure is reported, never fatal.
        except Exception as exc:
            errors.append(f"The recipes failed: {sanitize(str(exc))}")
            queue.append(Finding("", "warning", "recipe", "The recipes failed", sanitize(str(exc))))

    def _flush(self) -> None:
        if not self._pending:
            return
        start = len(self._findings)
        while self._pending:
            finding = self._pending.popleft()
            # Athena's checks and a recipe can find the same thing. It's shown once.
            if finding.key not in self._keys:
                self._keys.add(finding.key)
                self._findings.append(finding)
        if len(self._findings) > start:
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
            if not self._visible(finding):
                continue
            table.add_row(
                self._type_cell(finding),
                Text(sanitize(finding.path)),
                Text(sanitize(finding.title)),
                key=str(index),
            )
        table.sort("type", "file", key=row_order)
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), animate=False)
        self._show_selected()

    def _visible(self, finding: Finding) -> bool:
        """With Recursive off, findings from subfolders stay cached but aren't shown."""
        if self._recursive():
            return not (is_skipped_subfolders(finding) and self._subfolders_done)
        # Files inside an archive are shown with it: only the archive's own path counts.
        return "/" not in finding.path.split("!", 1)[0]

    def _type_cell(self, finding: Finding) -> Text:
        mark = DONE_MARK if finding.key in self._done else ""
        styles = kind_styles(self.app.current_theme)
        return Text(mark + KIND_LABELS[finding.kind], style=styles[finding.kind])

    def _update_next_steps(self) -> None:
        """Put a fresh 'Next steps' guide at the top, built from everything found so far."""
        kept = [f for f in self._findings if f.title != ranking.TITLE]
        guide = ranking.current().build(kept)
        if guide is None and len(kept) == len(self._findings):
            return
        self._findings = [guide, *kept] if guide else kept
        self._keys = {finding.key for finding in self._findings}
        self._rebuild()

    def _finish(self, message: str | None) -> None:
        if self._flush_timer is not None:
            self._flush_timer.stop()
            self._flush_timer = None
        self._flush()
        self._scan_active = False
        self._update_next_steps()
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
        self._part("detail", Static).update(describe_finding(finding, self._done, self._notes))

    def action_copy(self) -> None:
        finding = self._selected()
        if finding is None:
            self._status("There's nothing to copy yet.")
            return
        if finding.title == ranking.TITLE:
            # The guide sits at the top, where the cursor starts, so y there copies the first flag.
            finding = next((f for f in self._findings if f.kind == "flag"), finding)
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

    def action_learn(self) -> None:
        from athena.tui.learning_ui import LearnDialog

        finding = self._selected()
        resources = learning.resources_for(finding) if finding else []
        lesson = learning.lesson_for(finding) if finding else None
        title = lesson[1] if lesson else "Potential learning resources"
        if not resources and not lesson:
            resources, title = learning.getting_started(), "Getting started with CTFs"
        if not resources and not lesson:
            self._status("There are no learning resources to show.")
            return
        text = lesson[2] if lesson else ""
        self.app.push_screen(LearnDialog(title, resources, text), self._open_resource)

    def _open_resource(self, url: str | None) -> None:
        if url:
            self.post_message(RunSuggestion(Suggestion(self.TOOL_NAME, "", OPEN_URL, url)))
            self._status(f"Opened {sanitize(url)} in your browser.")

    def action_writeup(self) -> None:
        """Write a Markdown write-up of this challenge, beside its progress file."""
        saving = self._saving()
        writeup = parts.provider("writeup")
        if saving is None or writeup is None:
            return
        if self._scan_active or not self._findings:
            self._status("Analyse something first, and let it finish.")
            return
        base = self._progress_file or saving.default_progress_file(
            self.TOOL_NAME, self._part("path", PathInput).value
        )
        target = base.with_name(base.stem + ".writeup.md")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(writeup.build(self._current_progress()), encoding="utf-8")
        except OSError as exc:
            self._status(f"Couldn't write it: {exc}")
            return
        self._status(f"Wrote {sanitize(str(target))}")

    def action_view_file(self) -> None:
        """Open the first image a recipe saved for this finding."""
        finding = self._selected()
        images = [
            f
            for f in (finding.files if finding else ())
            if f.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp"))
        ]
        if not images:
            self._status("This finding has no saved image. Press a for its saved files, if any.")
            return
        try:
            self._image_opener(Path(images[0]), recipe_scan.artifacts_root())
        except browser.BrowserError as exc:
            self._status(str(exc))
        else:
            self._status(f"Opened {sanitize(Path(images[0]).name)}.")

    def action_open_files(self) -> None:
        finding = self._selected()
        if not finding or not finding.files:
            self._status("This finding has no saved files.")
            return
        try:
            self._folder_opener(Path(finding.files[0]).parent, recipe_scan.artifacts_root())
        except browser.BrowserError as exc:
            self._status(str(exc))

    def action_copy_path(self) -> None:
        finding = self._selected()
        file = self._file_of(finding) if finding else None
        if file is None:
            self._status("This finding isn't about one file.")
            return
        try:
            self._copier(str(file))
        except clipboard.ClipboardError as exc:
            self._status(str(exc))
        else:
            self._status(f"Copied {sanitize(str(file))}")

    def _file_of(self, finding: Finding) -> Path | None:
        """The full path of the file a finding is about. Findings store it relative to the scan."""
        if not finding.path or self._scan_root is None:
            return None
        root = self._scan_root
        if not root.is_dir():
            root = root.parent
        return (root / finding.path.split("!", 1)[0]).absolute()

    def _recursive(self) -> bool:
        return self._part("recursive", Toggle).value

    def action_toggle_recursive(self) -> None:
        toggle = self._part("recursive", Toggle)
        toggle.value = not toggle.value

    @on(Toggle.Changed)
    def _recursive_changed(self, event: Toggle.Changed) -> None:
        if event.checkbox.id != self._part_id("recursive"):
            return
        event.stop()
        root = self._scan_root
        has_results = bool(self._findings) and root is not None and root.is_dir()
        if not event.value:
            self._rebuild()
            self._status("Recursive is off: subfolders are hidden, and kept for when it's back on.")
            return
        if not has_results or self._subfolders_done:
            self._rebuild()
            self._status("Recursive is on: folders are scanned with their subfolders.")
            return
        if self._scan_active:
            self._status("Recursive is on. It applies once this scan finishes. Press F5 then.")
            return
        if self._flag_prefix() != self._scanned_prefix:
            self._status("The flag prefix changed, so press F5 to rescan everything with it.")
            self._rebuild()
            return
        self._rebuild()
        self._begin("Scanning the subfolders too, without reading the rest again...")
        self._scan_subfolders(root, self._flag_prefix(), self._cancel_scan)

    def action_refresh(self) -> None:
        """Forget the cached results and scan the current path again, with the current options."""
        path = self._part("path", PathInput).value
        if self._scan_active:
            self._status("Wait for the analysis to finish, or press x, first.")
            return
        self._start(path)

    def action_stop(self) -> None:
        if self._scan_active:
            self._cancel_scan.set()
            self._status("Stopping...")

    # ---- recipes and history

    def action_recipes(self) -> None:
        from athena.tui.recipes_ui import RecipesDialog

        self.app.push_screen(RecipesDialog(self.TOOL_NAME))

    def action_history(self) -> None:
        from athena.tui.recipes_ui import HistoryDialog

        self.app.push_screen(HistoryDialog(self.TOOL_NAME), self._run_again)

    def _run_again(self, entry: history.Entry | None) -> None:
        if entry is None:
            return
        if self._scan_active:
            self._status("Wait for the analysis to finish, or press x, first.")
            return
        recipe = recipes.load_section(self.TOOL_NAME).get(entry.recipe)
        if recipe is None or not recipe.enabled:
            self._status(f"The recipe '{sanitize(entry.recipe)}' isn't available any more.")
            return
        file = Path(entry.file)
        if not file.is_file() or file.is_symlink():
            self._status(f"{sanitize(entry.file)} isn't there any more.")
            return
        self._begin(f"Running {sanitize(recipe.title)} again... Press x to stop.")
        self._rerun(recipe, file, self._flag_prefix(), self._cancel_scan)

    @work(thread=True, group="analysis-scan")
    def _rerun(self, recipe, file: Path, prefix: str, cancel: threading.Event) -> None:
        relative = None
        root = self._scan_root
        if root is not None:
            folder = root if root.is_dir() else root.parent
            if file.is_relative_to(folder):
                relative = str(file.relative_to(folder))
        if relative is None:
            # Not part of the current scan, so it's shown by its full path.
            self._scan_root, relative = file.parent, file.name
        for finding in recipe_scan.run_one(self.TOOL_NAME, recipe, file, prefix, cancel, relative):
            self._pending.append(finding)
        self.app.call_from_thread(self._finish, "Stopped." if cancel.is_set() else None)

    # ---- progress

    def action_toggle_done(self) -> None:
        finding = self._selected()
        if finding is None:
            self._status("There's nothing to mark yet.")
            return
        if finding.title == ranking.TITLE:
            self._status("Mark the findings below as done. This guide updates by itself.")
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

    def _saving(self):
        """What saves progress, which comes with the CTF part. Other pages can do without it."""
        saving = parts.provider("progress")
        if saving is None:
            self._status("Saving progress comes with the CTF part: athena install ctf")
        return saving

    def _current_progress(self):
        return parts.provider("progress").Progress(
            self.TOOL_NAME,
            self._part("path", PathInput).value,
            self._flag_prefix(),
            list(self._findings),
            set(self._done),
            self._notes,
        )

    def action_save(self) -> None:
        saving = self._saving()
        if saving is None:
            return
        if self._scan_active:
            self._status("Wait for the analysis to finish, or press x, before saving.")
            return
        default = self._progress_file or saving.default_progress_file(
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
        saving = parts.provider("progress")
        try:
            saving.save(self._current_progress(), file)
        except saving.ProgressError as exc:
            self._status(str(exc))
            return
        self._progress_file = file
        self._status(f"Saved to {sanitize(str(file))}")

    def action_load(self) -> None:
        saving = self._saving()
        if saving is None:
            return
        if self._scan_active:
            self._status("Wait for the analysis to finish, or press x, before loading.")
            return
        default = self._progress_file or saving.default_progress_file(self.TOOL_NAME, "x").parent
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
        saving = parts.provider("progress")
        try:
            loaded = saving.load(file, self.TOOL_NAME)
        except saving.ProgressError as exc:
            self._status(str(exc))
            return
        self._findings = loaded.findings
        self._keys = {finding.key for finding in loaded.findings}
        self._done = loaded.done
        self._notes = loaded.notes
        self._progress_file = file
        self._part("path", PathInput).value = loaded.path
        self._scan_root = Path(loaded.path.strip()).expanduser() if loaded.path.strip() else None
        self._scanned_prefix = loaded.flag_prefix
        # Saved progress may or may not include subfolders. Turning Recursive on fills in any gaps.
        self._subfolders_done = any("/" in finding.path for finding in loaded.findings)
        if self.HAS_FLAG_PREFIX:
            self._part("prefix", Input).value = loaded.flag_prefix
        self._part("findings", DataTable).clear()
        self._rebuild()
        self._update_next_steps()
        self._part("findings", DataTable).focus()
        self._status(
            f"Loaded {len(loaded.findings)} findings. Check any commands from a file before use."
        )

    def _status(self, message: str) -> None:
        self._part("status", Static).update(message)


class _Prefixed:
    """Adds findings to a queue with a subfolder's name in front of their paths."""

    def __init__(self, queue: deque[Finding], folder: str) -> None:
        self._queue = queue
        self._folder = folder

    def append(self, finding: Finding) -> None:
        if is_skipped_subfolders(finding):
            return  # Nothing is skipped inside a subfolder scanned recursively.
        path = f"{self._folder}/{finding.path}" if finding.path else ""
        self._queue.append(replace(finding, path=path))


def _subfolders(root: Path) -> list[Path]:
    """The subfolders a non-recursive scan of root left out."""
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return []
    return [
        entry
        for entry in entries
        if entry.is_dir()
        and not entry.is_symlink()
        and entry.name not in SKIPPED_FOLDERS
        # The top-level scan already reported a .git folder as a repository.
        and entry.name != ".git"
    ]


def row_order(cells: tuple[Text, Text]) -> tuple[int, str]:
    """The same order as Finding.order, read back from a row's type and file cells."""
    kind, path = cells
    return KIND_ORDER[_KIND_BY_LABEL[kind.plain.removeprefix(DONE_MARK)]], path.plain


def describe_finding(finding: Finding | None, done: set, notes: str) -> str:
    lines: list[str] = []
    if finding is not None:
        lines.append(finding.title)
        if finding.key in done:
            lines.append("Marked as done.")
        if finding.path:
            lines.append(f"File: {finding.path}  (c copies its full path)")
        if finding.detail:
            lines.append(finding.detail)
        if finding.commands:
            heading = (
                "Commands it ran, in the sandbox:"
                if finding.kind == "output"
                else ("Commands to try yourself:")
            )
            lines += ["", heading]
            for command in finding.commands:
                missing = "" if command_is_available(command) else "  (not installed)"
                first, *rest = command.splitlines() or [""]
                lines.append(f"  $ {first}{missing}")
                lines += [f"    {line}" for line in rest]
    if finding is not None and finding.files:
        lines += ["", "Saved files (v opens an image, a opens the folder):"]
        lines += [f"  {path}" for path in finding.files[:10]]
    resources = learning.resources_for(finding) if finding is not None else []
    if resources:
        lines += ["", "Potential learning resources (o shows a short lesson and opens these):"]
        lines += [f"  - {item.title}, {item.site}: {item.url}" for item in resources]
    if notes:
        lines += ["", "Your notes:", notes]
    if finding is None and not notes:
        lines += ["New to CTFs? Press o for beginner guides, or p to enter a path."]
    return sanitize("\n".join(lines))
