"""The Agent memory page: read what your agents noted, and say what's right."""

import sqlite3

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Input, OptionList
from textual.widgets.option_list import Option

from athena.core import git_sync
from athena.core.sanitize import sanitize
from athena.domains.library import format as fmt
from athena.domains.library import state, store
from athena.tools.lib import ops, wire
from athena.tui.pane import ToolPane
from athena.tui.report_view import Selectable, copy_text
from athena.tui.widgets import ConfirmDialog, PromptDialog

FILTERS = {
    "All": lambda item: item.active,
    "Dead ends": lambda item: item.active and item.entry.outcome == "dead_end",
    "Trusted": lambda item: item.active and item.trusted,
    "Needs review": lambda item: item.active and (item.needs_review or not item.trusted),
    "Stale": lambda item: item.active and (item.stale or item.expired),
}
EMPTY = (
    "No notes yet.\n\nYour agents add them with: athena lib record\n"
    "You can too. Each stays unverified until you read it here and press v."
)
ERRORS = (
    ops.LibError,
    store.Rejected,
    fmt.BadEntry,
    git_sync.UnsafeRemote,
    OSError,
    ValueError,
    sqlite3.Error,
)


def matches(item: state.Item, words: str) -> bool:
    """Every word is somewhere in the entry."""
    text = f"{item.entry.id} {item.entry.title} {' '.join(item.entry.tags)} {item.entry.body}"
    return all(word in text.casefold() for word in words.casefold().split())


def row(item: state.Item) -> Text:
    mark, style = ("✓", "green") if item.trusted else ("?", "yellow")
    line = Text(f"{mark} ", style=style, no_wrap=True, overflow="ellipsis")
    line.append(f"{wire.entry_label(item)}: ", style="dim")
    line.append(sanitize(item.entry.title), style="")
    return line


class LibraryPane(ToolPane):
    DEFAULT_CSS = """
    LibraryPane #lib-search { display: none; }
    LibraryPane #lib-search.shown { display: block; }
    LibraryPane #lib-body { height: 1fr; }
    LibraryPane #lib-list { width: 2fr; height: 1fr; }
    LibraryPane #lib-detail { width: 3fr; height: 1fr; }
    """
    BINDINGS = [
        ("slash", "search", "Search"),
        ("f", "filter", "Filter"),
        ("v", "verify", "Trust"),
        ("d", "demote", "Demote"),
        ("g", "linked", "Linked"),
        ("s", "sync", "Sync"),
        Binding("c", "copy_handle", "Copy id", show=False),
        Binding("f5", "reload", "Read again", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._items: list[state.Item] = []
        self._shown: dict[str, state.Item] = {}
        self._filter = "All"
        self._words = ""
        self._hidden = ""

    def compose(self) -> ComposeResult:
        yield Input(placeholder="Words to look for, Esc to clear", id="lib-search", compact=True)
        with Horizontal(id="lib-body"):
            yield OptionList(id="lib-list", classes="panel", markup=False)
            with VerticalScroll(id="lib-detail", classes="panel") as box:
                box.border_title = "Note"
                yield Selectable("Reading...", id="lib-text")

    def on_mount(self) -> None:
        self.action_reload()

    def on_key(self, event) -> None:
        if event.key == "escape" and self.query_one("#lib-search").has_focus:
            event.stop()
            self._words = ""
            self.query_one("#lib-search", Input).value = ""
            self._close_search()

    def action_reload(self) -> None:
        self._read()

    @work(thread=True, exclusive=True, group="lib-read")
    def _read(self) -> None:
        try:
            items, hidden = ops.browse()
        except ERRORS as exc:
            self.app.call_from_thread(self._failed, str(exc))
            return
        self.app.call_from_thread(self._loaded, items, hidden)

    def _failed(self, problem: str) -> None:
        self.query_one("#lib-text", Selectable).update(
            Text(f"Couldn't read the library: {sanitize(problem)}")
        )

    def _loaded(self, items: list[state.Item], hidden: str) -> None:
        self._items, self._hidden = items, hidden
        self._fill()

    def _fill(self, keep: str | None = None) -> None:
        """List what matches, keeping the highlighted entry where it can."""
        options = self.query_one("#lib-list", OptionList)
        current = keep or self._current_key()
        chosen = [
            item
            for item in self._items
            if FILTERS[self._filter](item) and matches(item, self._words)
        ]
        self._shown = {f"{item.library.scope}:{item.entry.id}": item for item in chosen}
        options.clear_options()
        options.add_options([Option(row(item), id=key) for key, item in self._shown.items()])
        options.border_title = f"{self._filter} ({len(chosen)})"
        if chosen:
            keys = list(self._shown)
            options.highlighted = keys.index(current) if current in keys else 0
        self._show_detail()

    def _current_key(self) -> str | None:
        options = self.query_one("#lib-list", OptionList)
        if options.highlighted is None or not options.option_count:
            return None
        return options.get_option_at_index(options.highlighted).id

    def _current(self) -> state.Item | None:
        item = self._shown.get(self._current_key() or "")
        if item is None:
            self.app.notify("No note is selected.")
        return item

    @on(OptionList.OptionHighlighted, "#lib-list")
    def _highlighted(self) -> None:
        self._show_detail()

    def _show_detail(self) -> None:
        item = self._shown.get(self._current_key() or "")
        if item:
            text = wire.entry_text(item, self._links(item))
        elif self._items:
            text = "Nothing matches. Press f for another filter, or / to search."
        else:
            text = EMPTY
        if self._hidden:
            text += (
                f"\n\nThis project came with notes of its own, hidden until you trust them: "
                f"{sanitize(self._hidden)}\nLook through .athena/library, then run: "
                "athena lib trust"
            )
        self.query_one("#lib-text", Selectable).update(Text(text))
        self.query_one("#lib-detail").scroll_home(animate=False)

    def _links(self, item: state.Item) -> list[tuple[str, str]]:
        """Linked notes, in both directions."""
        entry = item.entry
        links = [("supersedes", other) for other in entry.supersedes]
        links += [("related", other) for other in entry.related]
        for other in self._items:
            if entry.id in other.entry.supersedes:
                links.append(("superseded_by", other.entry.id))
            if entry.id in other.entry.related:
                links.append(("related", other.entry.id))
        return list(dict.fromkeys(links))

    def action_search(self) -> None:
        field = self.query_one("#lib-search", Input)
        field.add_class("shown")
        field.focus()

    def _close_search(self) -> None:
        self.query_one("#lib-search").remove_class("shown")
        self.query_one("#lib-list").focus()

    @on(Input.Changed, "#lib-search")
    def _searching(self, event: Input.Changed) -> None:
        self._words = event.value
        self._fill()

    @on(Input.Submitted, "#lib-search")
    def _searched(self) -> None:
        self._close_search()

    def action_filter(self) -> None:
        names = list(FILTERS)
        self._filter = names[(names.index(self._filter) + 1) % len(names)]
        self._fill()

    def action_linked(self) -> None:
        item = self._current()
        if not item:
            return
        ids = {other for _rel, other in self._links(item)}
        linked = next((one for one in self._items if one.entry.id in ids), None)
        if not linked:
            self.app.notify("This note has no linked notes here.")
            return
        if not linked.active:
            self.app.notify(f"{linked.entry.id} was archived or replaced.")
            return
        self._filter, self._words = "All", ""
        self.query_one("#lib-search", Input).value = ""
        self._fill(f"{linked.library.scope}:{linked.entry.id}")

    def action_verify(self) -> None:
        item = self._current()
        if item and item.trusted:
            self.app.notify("You already trust this note.")
        elif item:
            # The exact text on screen: if the file changed since, it isn't trusted.
            self._change(f"Trusted {item.entry.id}.", ops.verify, item.entry.id, sha=item.sha)

    def action_demote(self) -> None:
        item = self._current()
        if not item:
            return

        def answered(reason: str | None) -> None:
            if reason:
                self._change(f"Demoted {item.entry.id}.", ops.demote, item.entry.id, reason)

        self.app.push_screen(PromptDialog("What went wrong when you followed it?"), answered)

    def action_sync(self) -> None:
        def answered(yes: bool | None) -> None:
            if yes:
                self._sync()

        self.app.push_screen(
            ConfirmDialog(
                "Commit your personal notes, and exchange them with the Git addresses you added? "
                "Project notes are never sent."
            ),
            answered,
        )

    def action_copy_handle(self) -> None:
        if item := self._current():
            copy_text(self, f"lib:{item.library.scope}:{item.entry.id}", "the note's id")

    @work(thread=True, group="lib-change")
    def _change(self, done: str, action, *args, **options) -> None:
        try:
            action(*args, **options)
        except ERRORS as exc:
            done = sanitize(str(exc))
        self.app.call_from_thread(self.app.notify, done, markup=False)
        self.app.call_from_thread(self.action_reload)

    @work(thread=True, exclusive=True, group="lib-sync")
    def _sync(self) -> None:
        try:
            result = ops.sync()
            remotes = [f"{item['remote']}: {item['status']}" for item in result["remotes"]]
            text = "\n".join(remotes) or (
                "Saved here only. To add a backup: athena lib sync --remote ADDRESS"
            )
        except ERRORS as exc:
            text = str(exc)
        self.app.call_from_thread(self.app.notify, sanitize(text), markup=False)
        self.app.call_from_thread(self.action_reload)
