"""The search tab: find where a username exists, or build searches for a real name."""

import asyncio
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Button, DataTable, Input, Label, Static

from athena.core.browser import MAX_TABS, BrowserError, open_url, open_urls
from athena.tools.osint.lookup import LookupResult, UsernameError, lookup, validate_username
from athena.tools.osint.names import InvalidNameError, is_name, username_variants, validate_name
from athena.tools.osint.profiles import ProfileError, ProfileStore
from athena.tools.osint.settings import Settings, SettingsError, load_settings
from athena.tools.osint.sites import SiteCatalog, SitesError, load_sites
from athena.tools.osint.smart import Clue, build_searches, clue_matches, parse_clues
from athena.tui.widgets import Option, OptionsPanel, PromptDialog, Toggle

IDLE_MESSAGE = "Press u to enter a username or real name, and c to add clues about the person."
EMPTY_SEARCH = "Enter a username or real name first."
SUBTITLE = "same name doesn't mean same person"
STATUS_STYLES = {
    "found": ("exists", "green"),
    "search": ("web search", "cyan"),
    "variant": ("try username", "magenta"),
    "platform": ("check yourself", "yellow"),
    "manual": ("check yourself", "yellow"),
    "unknown": ("unclear", "dim"),
}
# Finds go first, or they'd land below dozens of links to check by hand.
STATUS_ORDER = {"found": 0, "variant": 1, "search": 2, "platform": 3, "manual": 4, "unknown": 5}
CLUE_MARK = " ★"


@dataclass(frozen=True)
class Row:
    status: str
    site: str
    category: str
    url: str
    clue: bool = False
    likely: bool = False

    @property
    def order(self) -> tuple[int, bool, bool]:
        return STATUS_ORDER[self.status], not self.clue, self.likely


class UsernamesTab(Vertical, can_focus=True):
    DEFAULT_CSS = """
    UsernamesTab { height: 1fr; }
    UsernamesTab #username-label, UsernamesTab #clues-label { padding-right: 1; }
    UsernamesTab #username { width: 22; }
    UsernamesTab #clues-option { width: 1fr; }
    UsernamesTab #clues { width: 1fr; }
    UsernamesTab #results-panel { height: 1fr; }
    UsernamesTab #results { height: 1fr; }
    UsernamesTab #lookup-status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        ("u", "edit_username", "Search"),
        ("c", "edit_clues", "Clues"),
        ("o", "open_link", "Open"),
        ("m", "open_major", "Socials"),
        ("s", "open_searches", "Searches"),
        ("a", "add_to_profile", "Add to profile"),
        ("x", "stop", "Stop"),
        ("v", "toggle_unclear", "Unclear"),
        ("h", "toggle_sherlock", ""),
        ("escape", "leave_input", ""),
    ]

    def __init__(
        self,
        store: ProfileStore,
        loader: Callable[[], SiteCatalog] = load_sites,
        checker: Callable[..., AsyncIterator[LookupResult]] = lookup,
        opener: Callable[[str], None] = open_url,
        many_opener: Callable[[Sequence[str]], None] = open_urls,
        settings_loader: Callable[[], Settings] = load_settings,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._store = store
        self._loader = loader
        self._checker = checker
        self._opener = opener
        self._many_opener = many_opener
        self._settings_loader = settings_loader
        self._lookup_active = False
        self._rows: list[Row] = []
        self._show_unclear = False
        self._use_sherlock = True
        self._last_username = ""
        self._last_name = ""
        self._last_clues: list[Clue] = []

    def compose(self) -> ComposeResult:
        with OptionsPanel(title="Search", id="search-panel"):
            with Option():
                yield Label("Name or username", id="username-label")
                yield Input(placeholder="realgamer or Jane Doe", id="username", compact=True)
            with Option(id="clues-option"):
                yield Label("Clues", id="clues-label")
                yield Input(
                    placeholder="works at microsoft, has a binance account",
                    id="clues",
                    compact=True,
                )
        with OptionsPanel(id="options"):
            yield Toggle("Unclear", id="unclear-toggle")
            yield Toggle("Sherlock", id="sherlock-toggle", value=True)
            yield Button("Major socials", id="major", compact=True)
            yield Button("Web searches", id="searches", compact=True)
        with Vertical(id="results-panel", classes="panel") as panel:
            panel.border_title = "Results"
            panel.border_subtitle = SUBTITLE
            yield DataTable(id="results", cursor_type="row", zebra_stripes=True)
        yield Static(IDLE_MESSAGE, id="lookup-status", markup=False)

    def on_mount(self) -> None:
        table = self.query_one("#results", DataTable)
        table.add_column("Status", key="status")
        table.add_column("Site", key="site")
        table.add_column("Category", key="category")
        table.add_column("Link", key="link")

    def prefill(self, username: str, clues: list[str]) -> None:
        """Fill in the search without starting it, so nothing is contacted until Enter."""
        self.query_one("#username", Input).value = username
        self.query_one("#clues", Input).value = ", ".join(clues)
        self.query_one("#username", Input).focus()
        self._status("Press Enter to start the lookup.")

    def action_edit_username(self) -> None:
        self.query_one("#username", Input).focus()
        self._status("Type a username or real name, then press Enter to start.")

    def action_edit_clues(self) -> None:
        self.query_one("#clues", Input).focus()
        self._status("Type what you know, separated by commas, then press Enter to start.")

    def action_leave_input(self) -> None:
        self.focus()

    @on(Input.Submitted, "#username, #clues")
    def _search_submitted(self, _event: Input.Submitted) -> None:
        if self._lookup_active:
            self._status("A lookup is already running. Press x to stop it.")
            return
        text = self.query_one("#username", Input).value
        clues = parse_clues(self.query_one("#clues", Input).value)
        if is_name(text):
            self._start_name_search(text, clues)
            return
        username = self._valid_username(text)
        if username is not None:
            self._last_name = ""
            self._start_lookup(username, clues)

    def _valid_username(self, text: str) -> str | None:
        if not text.strip():
            self._status(EMPTY_SEARCH)
            return None
        try:
            return validate_username(text)
        except UsernameError as exc:
            self._status(str(exc))
            return None

    def _start_lookup(self, username: str, clues: list[Clue]) -> None:
        self.query_one("#results", DataTable).focus()
        self._lookup_active = True
        self._last_username = username
        self._last_clues = clues
        self._run_lookup(username, clues, self._last_name)

    def _start_name_search(self, text: str, clues: list[Clue]) -> None:
        try:
            name = validate_name(text)
            settings = self._settings_loader()
        except (InvalidNameError, SettingsError) as exc:
            self._status(str(exc))
            return
        self._last_username = ""
        self._last_name = name
        self._last_clues = clues
        self._rows = [
            *(Row("variant", variant, "username", "") for variant in username_variants(name)),
            *(
                Row("search", search.query, "search", search.url)
                for search in build_searches([name], clues, settings.search_url)
            ),
            *(
                Row("platform", site, "people search", url)
                for site, url in settings.major_name_links(name)
            ),
        ]
        table = self.query_one("#results", DataTable)
        table.clear()
        self._rebuild_table()
        table.focus()
        self._status(
            "No sites were contacted. Press Enter on a username to check it, or o to open a link."
        )

    @on(DataTable.RowSelected, "#results")
    def _row_chosen(self, event: DataTable.RowSelected) -> None:
        if self._lookup_active:
            return
        row = self._rows[int(event.row_key.value)]
        if row.status == "variant":
            self.query_one("#username", Input).value = row.site
            self._start_lookup(row.site, self._last_clues)

    @work(exclusive=True, group="osint-lookup")
    async def _run_lookup(self, username: str, clues: list[Clue], name: str = "") -> None:
        try:
            self._status("Loading the site list...")
            catalog = await asyncio.to_thread(self._loader)
            if not self._use_sherlock:
                catalog = catalog.without_sherlock()
            settings = await asyncio.to_thread(self._settings_loader)
            matched = clue_matches(clues, catalog)
            self._rows = self._starting_rows(username, name, clues, catalog, settings, matched)
            self.query_one("#results", DataTable).clear()
            self._rebuild_table()
            # Sites matching a clue are checked first, so their answers arrive soonest.
            sites = sorted(catalog.checkable, key=lambda site: site.name not in matched)
            counts = {"found": 0, "not_found": 0, "unknown": 0}
            async for result in self._checker(username, sites):
                counts[result.status] += 1
                self._add_result(result, result.site in matched)
                self._status(
                    f"Checked {sum(counts.values())} of {len(sites)}: found {counts['found']}, "
                    f"unclear {counts['unknown']}. Press x to stop."
                )
            self._status(
                f"Done: found {counts['found']}, not found {counts['not_found']}, "
                f"unclear {counts['unknown']}." + (f" {catalog.warning}" if catalog.warning else "")
            )
        except (SitesError, SettingsError) as exc:
            self._status(str(exc))
        finally:
            self._lookup_active = False

    def _starting_rows(
        self,
        username: str,
        name: str,
        clues: list[Clue],
        catalog: SiteCatalog,
        settings: Settings,
        matched: set[str],
    ) -> list[Row]:
        rows = [
            Row("manual", site.name, site.category, site.url_for(username), site.name in matched)
            for site in catalog.manual
        ]
        if clues or name:
            identifiers = [username, name] if name else [username]
            searches = build_searches(identifiers, clues, settings.search_url)
            rows = [Row("search", s.query, "search", s.url) for s in searches] + rows
        return rows

    def _add_result(self, result: LookupResult, clue: bool) -> None:
        if result.status == "not_found":
            return
        row = Row(
            result.status, result.site, result.category, result.url, clue, result.is_likely_only
        )
        self._rows.append(row)
        if row.status == "found" or clue:
            self._rebuild_table()
        elif self._is_visible(row):
            self._add_table_row(len(self._rows) - 1, row)

    def _is_visible(self, row: Row) -> bool:
        return row.status != "unknown" or self._show_unclear

    def _rebuild_table(self) -> None:
        table = self.query_one("#results", DataTable)
        selected = None
        # A cursor still on the top row stays there, so the newest find is what's selected.
        if table.row_count and table.cursor_row > 0:
            selected = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        table.clear()
        for index, row in sorted(enumerate(self._rows), key=lambda item: item[1].order):
            if self._is_visible(row):
                self._add_table_row(index, row)
        # Keep the cursor on the same row, as finds keep arriving while you're reading.
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), animate=False)

    def _add_table_row(self, index: int, row: Row) -> None:
        label, style = STATUS_STYLES[row.status]
        if row.likely:
            label = "likely"
        if row.clue:
            label += CLUE_MARK
        # Site details come from an outside dataset, so they're never treated as markup.
        self.query_one("#results", DataTable).add_row(
            Text(label, style=style),
            Text(row.site),
            Text(row.category),
            Text(row.url),
            key=str(index),
        )

    def action_toggle_unclear(self) -> None:
        self.query_one("#unclear-toggle", Toggle).toggle()

    @on(Toggle.Changed, "#unclear-toggle")
    def _unclear_changed(self, event: Toggle.Changed) -> None:
        self._show_unclear = event.value
        self._rebuild_table()

    def action_toggle_sherlock(self) -> None:
        self.query_one("#sherlock-toggle", Toggle).toggle()

    @on(Toggle.Changed, "#sherlock-toggle")
    def _sherlock_changed(self, event: Toggle.Changed) -> None:
        self._use_sherlock = event.value
        state = "included in" if event.value else "left out of"
        self._status(f"Sherlock's sites will be {state} the next lookup.")

    def _selected_row(self) -> Row | None:
        table = self.query_one("#results", DataTable)
        if not table.row_count:
            return None
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        return self._rows[int(key)]

    def action_open_link(self) -> None:
        row = self._selected_row()
        if row is None:
            self._status("There's no link to open yet.")
            return
        if row.status == "variant":
            self._status("Press Enter to check this username.")
            return
        try:
            self._opener(row.url)
        except BrowserError as exc:
            self._status(str(exc))
        else:
            self._status(f"Opened {row.url}")

    @on(Button.Pressed, "#major")
    def action_open_major(self) -> None:
        text = self.query_one("#username", Input).value
        try:
            settings = self._settings_loader()
            if is_name(text):
                links = settings.major_name_links(validate_name(text))
            else:
                username = self._valid_username(text)
                if username is None:
                    return
                links = settings.major_links(username)
        except (InvalidNameError, SettingsError) as exc:
            self._status(str(exc))
            return
        self._open_tabs([url for _site, url in links], "major social")

    @on(Button.Pressed, "#searches")
    def action_open_searches(self) -> None:
        searches = [row.url for row in self._rows if row.status == "search"]
        if not searches:
            self._status("Add clues and run a lookup to build web searches.")
            return
        self._open_tabs(searches, "web search")

    def _open_tabs(self, urls: list[str], label: str) -> None:
        self._open_in_browser(urls[:MAX_TABS], label, len(urls))

    @work(thread=True, group="osint-browser")
    def _open_in_browser(self, urls: list[str], label: str, total: int) -> None:
        call = self.app.call_from_thread
        try:
            self._many_opener(urls)
        except BrowserError as exc:
            call(self._status, str(exc))
            return
        skipped = f" The other {total - len(urls)} were left out." if total > len(urls) else ""
        call(self._status, f"Opened {len(urls)} {label} tabs in your browser.{skipped}")

    def action_add_to_profile(self) -> None:
        row = self._selected_row()
        if row is None:
            self._status("Select a result to add to a profile.")
            return
        if row.status in ("search", "platform", "variant"):
            self._status("Only accounts can be added. Open or check this first.")
            return
        profiles, _errors = self._store.load_all()
        self.app.push_screen(
            PromptDialog(
                f"Add {row.site} to which profile? A new name creates one.",
                value=self._last_name,
                suggestions=[profile.name for profile in profiles],
            ),
            lambda name: self._add_row_to_profile(row, name),
        )

    def _add_row_to_profile(self, row: Row, name: str | None) -> None:
        if not name:
            return
        username = self._last_username
        clues = [clue.text for clue in self._last_clues]
        try:
            profiles, _errors = self._store.load_all()
            existing = next((p for p in profiles if p.name.casefold() == name.casefold()), None)
            slug = existing.slug if existing else self._store.create(name).slug
            self._store.add_details(slug, [username] if username else [], clues)
            source = "manual link" if row.status == "manual" else "username lookup"
            if row.likely:
                source = "username lookup (likely)"
            self._store.add_link(slug, row.url, source=source)
        except ProfileError as exc:
            self._status(str(exc))
        else:
            self._status(f"Added {row.site} to {name}, as unverified.")

    def action_stop(self) -> None:
        if not self._lookup_active:
            return
        self.workers.cancel_group(self, "osint-lookup")
        self._lookup_active = False
        self._status("Stopped.")

    def _status(self, message: str) -> None:
        self.query_one("#lookup-status", Static).update(message)
