"""The People tab: saved profiles, built from what you add and confirm."""

import os
import shlex
import subprocess
from collections.abc import Callable, Sequence

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult, SuspendNotSupported
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import DataTable, Input, OptionList, Static
from textual.widgets.option_list import Option as ListOption

from athena.core.browser import MAX_TABS, BrowserError, open_url, open_urls
from athena.core.sanitize import sanitize
from athena.tools.osint.profiles import (
    CONFIRMED,
    UNVERIFIED,
    Profile,
    ProfileError,
    ProfileStore,
)
from athena.tools.osint.settings import Settings, SettingsError, load_settings
from athena.tools.osint.smart import build_searches, parse_clues
from athena.tui.widgets import ConfirmDialog, PromptDialog

EMPTY_MESSAGE = "No profiles yet. Press n to create one."
STATUS_STYLES = {CONFIRMED: "green", UNVERIFIED: "yellow"}


class LookUpPerson(Message):
    """Asks for a username lookup to be filled in, ready to start."""

    def __init__(self, username: str, clues: list[str]) -> None:
        super().__init__()
        self.username = username
        self.clues = clues


def run_editor(path: str) -> None:
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "nano"
    subprocess.run([*shlex.split(editor), path], check=False)


class PeopleTab(Vertical, can_focus=True):
    DEFAULT_CSS = """
    PeopleTab { height: 1fr; }
    PeopleTab #people-body { height: 1fr; }
    PeopleTab #people-list-panel { width: 30; height: 1fr; }
    PeopleTab #people-search { width: 100%; }
    PeopleTab #people-list { height: 1fr; border: none; padding: 0; }
    PeopleTab #person-panel { width: 1fr; height: 1fr; }
    PeopleTab #person-details { height: auto; }
    PeopleTab #person-links { height: 1fr; }
    PeopleTab #person-notes-panel { height: 8; }
    PeopleTab #people-status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        ("n", "new_person", "New"),
        ("slash", "search", "Search"),
        ("a", "add_link", "Link"),
        ("o", "open_link", "Open"),
        ("c", "toggle_confirmed", "Confirm"),
        ("r", "remove_link", "Unlink"),
        ("l", "look_up", "Lookup"),
        ("w", "web_search", "Web"),
        ("e", "edit", "Edit"),
        ("d", "delete", "Delete"),
        ("escape", "leave_search", ""),
    ]

    def __init__(
        self,
        store: ProfileStore,
        opener: Callable[[str], None] = open_url,
        many_opener: Callable[[Sequence[str]], None] = open_urls,
        settings_loader: Callable[[], Settings] = load_settings,
        editor: Callable[[str], None] = run_editor,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._store = store
        self._opener = opener
        self._many_opener = many_opener
        self._settings_loader = settings_loader
        self._editor = editor
        self._profiles: list[Profile] = []
        self._current: Profile | None = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="people-body"):
            with Vertical(id="people-list-panel", classes="panel") as list_panel:
                list_panel.border_title = "People"
                yield Input(placeholder="Search", id="people-search", compact=True)
                yield OptionList(id="people-list", markup=False)
            with Vertical(id="person-panel"):
                with Vertical(id="person-details-panel", classes="panel") as details:
                    details.border_title = "Details"
                    details.styles.height = "auto"
                    yield Static("", id="person-details", markup=False)
                with Vertical(id="person-links-panel", classes="panel") as links:
                    links.border_title = "Links"
                    links.border_subtitle = "unverified until you confirm"
                    links.styles.height = "1fr"
                    yield DataTable(id="person-links", cursor_type="row", zebra_stripes=True)
                with VerticalScroll(id="person-notes-panel", classes="panel") as notes:
                    notes.border_title = "Notes"
                    yield Static("", id="person-notes", markup=False)
        yield Static(EMPTY_MESSAGE, id="people-status", markup=False)

    def on_mount(self) -> None:
        table = self.query_one("#person-links", DataTable)
        table.add_column("Status", key="status")
        table.add_column("Link", key="link")
        table.add_column("Source", key="source")
        self.reload()

    def reload(self, select: str | None = None) -> None:
        """Re-read the files, so hand edits always show up."""
        select = select or (self._current.slug if self._current else None)
        query = self.query_one("#people-search", Input).value
        all_profiles, errors = self._store.load_all()
        terms = query.casefold().split()
        self._profiles = [
            profile
            for profile in all_profiles
            if all(term in profile.search_text() for term in terms)
        ]
        people = self.query_one("#people-list", OptionList)
        people.clear_options()
        people.add_options([ListOption(sanitize(p.name), id=p.slug) for p in self._profiles])
        if errors:
            names = ", ".join(sorted(errors))
            self._status(f"Couldn't read: {names}. These files were left untouched.")
        elif not all_profiles:
            self._status(EMPTY_MESSAGE)
        elif not self._profiles:
            self._status("No profiles match that search.")
        else:
            self._status(f"{len(self._profiles)} of {len(all_profiles)} profiles.")
        index = next((i for i, p in enumerate(self._profiles) if p.slug == select), None)
        if index is None and self._profiles:
            index = 0
        if index is None:
            self._show(None)
        else:
            people.highlighted = index
            self._show(self._profiles[index])

    @on(OptionList.OptionHighlighted, "#people-list")
    def _person_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        self._show(next((p for p in self._profiles if p.slug == event.option.id), None))

    def _show(self, profile: Profile | None) -> None:
        self._current = profile
        details = self.query_one("#person-details", Static)
        table = self.query_one("#person-links", DataTable)
        notes = self.query_one("#person-notes", Static)
        table.clear()
        if profile is None:
            details.update("Nobody selected.")
            notes.update("")
            return
        lines = [profile.name]
        if profile.usernames:
            lines.append("Usernames: " + ", ".join(profile.usernames))
        if profile.clues:
            lines.append("Clues: " + "; ".join(profile.clues))
        details.update(sanitize("\n".join(lines)))
        for index, link in enumerate(profile.links):
            table.add_row(
                Text(link.status, style=STATUS_STYLES.get(link.status, "")),
                Text(sanitize(link.url)),
                Text(sanitize(link.source)),
                key=str(index),
            )
        notes.update(sanitize(profile.notes) or "No notes. Press e to edit this profile.")

    def _selected_link_url(self) -> str | None:
        table = self.query_one("#person-links", DataTable)
        if self._current is None or not table.row_count:
            return None
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        return self._current.links[int(key)].url

    def _require_person(self) -> Profile | None:
        if self._current is None:
            self._status("Select a profile first, or press n to create one.")
        return self._current

    def action_search(self) -> None:
        self.query_one("#people-search", Input).focus()

    @on(Input.Changed, "#people-search")
    def _search_changed(self, _event: Input.Changed) -> None:
        self.reload()

    @on(Input.Submitted, "#people-search")
    def _search_submitted(self, _event: Input.Submitted) -> None:
        self.query_one("#people-list", OptionList).focus()

    def action_leave_search(self) -> None:
        self.focus()

    def action_new_person(self) -> None:
        self.app.push_screen(PromptDialog("Name of the new profile:"), self._create_person)

    def ask_new_person(self, name: str) -> None:
        self.app.push_screen(PromptDialog("Name of the new profile:", name), self._create_person)

    def ask_add_link_to_person(self, url: str) -> None:
        profiles, _errors = self._store.load_all()
        self.app.push_screen(
            PromptDialog(
                f"Add {sanitize(url)} to which profile? A new name creates one.",
                suggestions=[profile.name for profile in profiles],
            ),
            lambda name: self._add_link_to_named(url, name),
        )

    def _add_link_to_named(self, url: str, name: str | None) -> None:
        if not name:
            return

        def change() -> None:
            profiles, _errors = self._store.load_all()
            match = next((p for p in profiles if p.name.casefold() == name.casefold()), None)
            slug = match.slug if match else self._store.create(name).slug
            self._store.add_link(slug, url)
            self.reload(select=slug)

        self._attempt(change, f"Added the link to {name}, as unverified.")

    def _create_person(self, name: str | None) -> None:
        if not name:
            return
        self._attempt(lambda: self.reload(select=self._store.create(name).slug), f"Created {name}.")

    def _attempt(self, change: Callable[[], None], message: str) -> None:
        try:
            change()
        except ProfileError as exc:
            self._status(str(exc))
        else:
            self._status(message)

    def action_add_link(self) -> None:
        if self._require_person():
            self.app.push_screen(PromptDialog("Link to add:"), self._add_link)

    def _add_link(self, url: str | None) -> None:
        person = self._current
        if not url or person is None:
            return

        def change() -> None:
            self._store.add_link(person.slug, url)
            self.reload()

        self._attempt(change, "Link added, as unverified.")

    def action_toggle_confirmed(self) -> None:
        url = self._selected_link_url()
        person = self._current
        if url is None or person is None:
            self._status("Select a link first.")
            return
        link = next(link for link in person.links if link.url == url)
        status = UNVERIFIED if link.status == CONFIRMED else CONFIRMED

        def change() -> None:
            self._store.set_link_status(person.slug, url, status)
            self.reload()

        self._attempt(change, f"Marked as {status}.")

    def action_remove_link(self) -> None:
        url = self._selected_link_url()
        person = self._current
        if url is None or person is None:
            self._status("Select a link first.")
            return

        def change() -> None:
            self._store.remove_link(person.slug, url)
            self.reload()

        self._attempt(change, "Link removed.")

    def action_open_link(self) -> None:
        url = self._selected_link_url()
        if url is None:
            self._status("Select a link first.")
            return
        try:
            self._opener(url)
        except BrowserError as exc:
            self._status(str(exc))
        else:
            self._status(f"Opened {url}")

    def action_look_up(self) -> None:
        person = self._require_person()
        if person is None:
            return
        # Without a username, the person's name still gives searches and possible usernames.
        target = person.usernames[0] if person.usernames else person.name
        self.post_message(LookUpPerson(target, person.clues))

    def action_web_search(self) -> None:
        person = self._require_person()
        if person is None:
            return
        try:
            settings = self._settings_loader()
        except SettingsError as exc:
            self._status(str(exc))
            return
        clues = parse_clues(", ".join(person.clues))
        searches = build_searches([person.name, *person.usernames], clues, settings.search_url)
        self._open_searches([search.url for search in searches])

    @work(thread=True, group="osint-browser")
    def _open_searches(self, urls: list[str]) -> None:
        call = self.app.call_from_thread
        try:
            self._many_opener(urls[:MAX_TABS])
        except BrowserError as exc:
            call(self._status, str(exc))
            return
        call(self._status, f"Opened {min(len(urls), MAX_TABS)} web search tabs in your browser.")

    def action_edit(self) -> None:
        person = self._require_person()
        if person is None:
            return
        path = str(self._store.path_for(person.slug))
        try:
            with self.app.suspend():
                self._editor(path)
        except SuspendNotSupported:
            self._editor(path)
        self.reload()

    def action_delete(self) -> None:
        person = self._require_person()
        if person is None:
            return
        self.app.push_screen(
            ConfirmDialog(f"Permanently delete the profile for {sanitize(person.name)}?"),
            lambda answer: self._delete(person, answer),
        )

    def _delete(self, person: Profile, answer: bool | None) -> None:
        if not answer:
            return

        def change() -> None:
            self._store.delete(person.slug)
            self._current = None
            self.reload()

        self._attempt(change, f"Deleted {sanitize(person.name)}.")

    def _status(self, message: str) -> None:
        self.query_one("#people-status", Static).update(message)
