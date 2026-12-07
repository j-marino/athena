"""The wordlists page in the TUI."""

import time

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.widgets import DataTable, Static

from athena.core import wordlists
from athena.core.sanitize import sanitize
from athena.core.wordlists import WordlistError
from athena.tui.pane import ToolPane
from athena.tui.widgets import ConfirmDialog

IDLE_MESSAGE = "g downloads the selected list, u makes it the one recipes use, x removes it."


def _size(count: float) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if count < 1024 or unit == "GB":
            return f"{count:.0f} {unit}" if unit == "bytes" else f"{count:.1f} {unit}"
        count /= 1024
    return ""


class WordlistsPane(ToolPane):
    DEFAULT_CSS = """
    WordlistsPane .lists-panel { height: 1fr; }
    WordlistsPane #lists { height: 1fr; }
    WordlistsPane .detail-panel { height: 9; }
    WordlistsPane #wordlists-status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        ("g", "get", "Get"),
        ("u", "use", "Use for recipes"),
        ("x", "remove", "Remove"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._rows: list[tuple[str, wordlists.Entry | None, wordlists.Installed | None]] = []
        self._busy = False

    def compose(self) -> ComposeResult:
        with Vertical(classes="panel lists-panel") as panel:
            panel.border_title = "Wordlists"
            yield DataTable(id="lists", cursor_type="row", zebra_stripes=True)
        with VerticalScroll(classes="panel detail-panel") as detail:
            detail.border_title = "Details"
            yield Static("", id="wordlist-detail", markup=False)
        yield Static(IDLE_MESSAGE, id="wordlists-status", markup=False)

    def on_mount(self) -> None:
        table = self.query_one("#lists", DataTable)
        for label in ("Kind", "Name", "Lines", "Size", "Status"):
            table.add_column(label, key=label.lower())
        self._reload()

    def on_focus(self) -> None:
        self.query_one("#lists", DataTable).focus()

    def _reload(self) -> None:
        table = self.query_one("#lists", DataTable)
        row = table.cursor_row
        table.clear()
        have = wordlists.installed()
        downloaded = {item.entry.name: item for item in have if item.entry}
        self._rows = []
        for category in wordlists.CATEGORIES:
            chosen = wordlists.chosen(category)
            for entry in (e for e in wordlists.catalogue() if e.category == category):
                item = downloaded.get(entry.name)
                self._rows.append((category, entry, item))
                self._add(
                    table,
                    category,
                    entry.name,
                    f"{entry.lines:,}",
                    _size(entry.bytes),
                    self._state(entry, item, chosen),
                )
            for item in (i for i in have if i.category == category and i.entry is None):
                self._rows.append((category, None, item))
                state = "yours, used by recipes" if chosen == item.path else "yours"
                self._add(table, category, item.path.name, "", _size(_bytes(item)), state)
        if self._rows:
            table.move_cursor(row=min(row, len(self._rows) - 1))
        self._show()

    @staticmethod
    def _state(entry, item, chosen) -> str:
        if item is None:
            return "default, not downloaded" if entry.default else ""
        state = "downloaded"
        if item.outdated:
            state = "newer version available"
        if chosen == item.path:
            state += ", used by recipes"
        return state

    @staticmethod
    def _add(table: DataTable, *cells: str) -> None:
        style = "" if cells[-1] and "not downloaded" not in cells[-1] else "dim"
        table.add_row(*(Text(sanitize(cell), style=style) for cell in cells))

    def _current(self):
        table = self.query_one("#lists", DataTable)
        if not self._rows or table.cursor_row >= len(self._rows):
            return None
        return self._rows[table.cursor_row]

    @on(DataTable.RowHighlighted, "#lists")
    def _highlighted(self, _event) -> None:
        self._show()

    def _show(self) -> None:
        current = self._current()
        text = ""
        if current:
            category, entry, item = current
            if entry:
                text = (
                    f"{entry.title}: {entry.description}\n"
                    f"{entry.lines:,} lines, {_size(entry.bytes)} to download. {entry.licence}.\n"
                    f"From {entry.url}"
                )
            if item:
                text += f"\nSaved at {item.path}"
            if not entry:
                text = f"Your own list, in {item.path}. Athena never changes or removes it."
            text += f"\n\nThis is a {category} list: {wordlists.CATEGORIES[category]}."
        self.query_one("#wordlist-detail", Static).update(sanitize(text))

    def _status(self, message: str) -> None:
        self.query_one("#wordlists-status", Static).update(message)

    def action_get(self) -> None:
        current = self._current()
        if current is None or current[1] is None:
            self._status("Choose one of Athena's lists to download.")
            return
        if self._busy:
            self._status("A download is already running.")
            return
        entry = current[1]
        self._busy = True
        self._status(f"Downloading {entry.name}...")
        self._download(entry)

    @work(thread=True, group="wordlist-download")
    def _download(self, entry: wordlists.Entry) -> None:
        last = [0.0]

        def progress(done: int, total: int) -> None:
            now = time.monotonic()
            if now - last[0] > 0.2:
                last[0] = now
                percent = done * 100 // max(total, 1)
                self.app.call_from_thread(
                    self._status, f"Downloading {entry.name}: {percent}% of {_size(total)}"
                )

        try:
            path = wordlists.download(entry, progress)
        except WordlistError as exc:
            message = str(exc)
        else:
            message = f"Saved {entry.name} to {path}"
        self.app.call_from_thread(self._downloaded, message)

    def _downloaded(self, message: str) -> None:
        self._busy = False
        self._status(sanitize(message))
        self._reload()

    def action_use(self) -> None:
        current = self._current()
        if current is None or current[2] is None:
            self._status("Download it first, with g.")
            return
        category, _entry, item = current
        try:
            wordlists.set_default(category, item.path.name)
        except WordlistError as exc:
            self._status(str(exc))
            return
        self._status(f"Recipes now use {item.path.name} for {category}.")
        self._reload()

    def action_remove(self) -> None:
        current = self._current()
        if current is None or current[2] is None:
            return
        _category, entry, item = current
        if entry is None:
            self._status(f"That's your own file. Delete {item.path} yourself if you want to.")
            return

        def answered(yes: bool | None) -> None:
            if yes:
                try:
                    wordlists.remove(entry.name)
                except WordlistError as exc:
                    self._status(str(exc))
                self._reload()

        self.app.push_screen(ConfirmDialog(f"Remove {entry.name}?"), answered)


def _bytes(item: wordlists.Installed) -> int:
    try:
        return item.path.stat().st_size
    except OSError:
        return 0
