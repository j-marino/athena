"""The Agent memory page: read what your agents noted, and say what's right."""

import sqlite3

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Input, OptionList, Static, Tree
from textual.widgets.option_list import Option

from athena.core import git_sync
from athena.core.sanitize import sanitize
from athena.domains.library import format as fmt
from athena.domains.library import state, store
from athena.tools.lib import ops, visual, wire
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
MAX_REJECTED = 8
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
    LibraryPane #lib-strip { height: 5; }
    LibraryPane #lib-list, LibraryPane #lib-map { width: 2fr; height: 1fr; }
    LibraryPane #lib-list { text-wrap: nowrap; text-overflow: ellipsis; }
    LibraryPane #lib-map { display: none; background: transparent; overflow-x: hidden; }
    LibraryPane.map #lib-map { display: block; width: 3fr; }
    LibraryPane.map #lib-detail { width: 2fr; }
    LibraryPane.map #lib-list { display: none; }
    LibraryPane #lib-detail { width: 3fr; height: 1fr; }
    """
    BINDINGS = [
        ("slash", "search", "Search"),
        ("f", "filter", "Filter"),
        ("m", "map", "Map"),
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
        self._rejected: list[dict] = []

    def compose(self) -> ComposeResult:
        yield Input(placeholder="Words to look for, Esc to clear", id="lib-search", compact=True)
        strip = Static("", id="lib-strip", classes="panel", markup=False)
        strip.border_title = "At a glance"
        yield strip
        with Horizontal(id="lib-body"):
            yield OptionList(id="lib-list", classes="panel", markup=False)
            notes = Tree("Library", id="lib-map", classes="panel")
            notes.border_title = "Map"
            yield notes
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
            items, hidden, rejected = ops.browse()
        except ERRORS as exc:
            self.app.call_from_thread(self._failed, str(exc))
            return
        self.app.call_from_thread(self._loaded, items, hidden, rejected)

    def _failed(self, problem: str) -> None:
        self.query_one("#lib-text", Selectable).update(
            Text(f"Couldn't read the library: {sanitize(problem)}")
        )

    def _loaded(self, items: list[state.Item], hidden: str, rejected: list[dict]) -> None:
        self._items, self._hidden, self._rejected = items, hidden, rejected
        frame = self.query_one("#lib-strip", Static)
        count = len(rejected)
        frame.border_subtitle = f"{count} file{'s'[: count != 1]} could not be read" * bool(count)
        strip = visual.strip(items, fmt.now()) if items else "Nothing here yet."
        self.query_one("#lib-strip", Static).update(strip)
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
        self._shown = {visual.key(item): item for item in chosen}
        options.clear_options()
        options.add_options([Option(row(item), id=key) for key, item in self._shown.items()])
        options.border_title = f"{self._filter} ({len(chosen)})"
        if chosen:
            keys = list(self._shown)
            options.highlighted = keys.index(current) if current in keys else 0
        notes = self.query_one("#lib-map", Tree)
        with self.prevent(Tree.NodeHighlighted):
            visual.draw(notes, chosen, self._links)
        notes.border_title = f"Map: {self._filter} ({len(chosen)})"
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

    @on(Tree.NodeHighlighted, "#lib-map")
    def _map_moved(self, event: Tree.NodeHighlighted) -> None:
        # The list follows the map, so every key works on the same note in both.
        if event.node.data in self._shown:
            self.query_one("#lib-list", OptionList).highlighted = list(self._shown).index(
                event.node.data
            )

    def action_map(self) -> None:
        """Switch between the list and the map."""
        self.toggle_class("map")
        self._focus_notes()

    def _focus_notes(self) -> None:
        self.query_one("#lib-map" if self.has_class("map") else "#lib-list").focus()

    @on(OptionList.OptionHighlighted, "#lib-list")
    def _highlighted(self) -> None:
        self._show_detail()

    def _show_detail(self) -> None:
        item = self._shown.get(self._current_key() or "")
        if item:
            text = wire.entry_text(item, self._links(item), person=True)
        elif self._items:
            text = "Nothing matches. Press f for another filter, or / to search."
        else:
            text = EMPTY
        if self._rejected:
            count = len(self._rejected)
            text += f"\n\n{count} file{'s'[: count != 1]} could not be read, so no agent sees them:"
            for bad in self._rejected[:MAX_REJECTED]:
                text += f"\n- {sanitize(bad['file'])}: {sanitize(bad['reason'])}"
            if count > MAX_REJECTED:
                text += f"\nand {count - MAX_REJECTED} more. See: athena lib status"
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
        self._focus_notes()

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
        self._fill(visual.key(linked))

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
