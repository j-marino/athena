"""The OSINT tool's page in the TUI: a Usernames tab and a People tab."""

from textual import on
from textual.app import ComposeResult
from textual.widgets import TabbedContent, TabPane

from athena.tools.osint.people_tab import LookUpPerson, PeopleTab
from athena.tools.osint.profiles import ProfileStore
from athena.tools.osint.usernames_tab import UsernamesTab
from athena.tui.pane import ToolPane


class OsintPane(ToolPane):
    DEFAULT_CSS = """
    OsintPane TabbedContent { height: 1fr; }
    OsintPane ContentSwitcher { height: 1fr; }
    OsintPane TabPane { height: 1fr; padding: 0; }
    """
    BINDINGS = [
        # The keys are in the tab titles, which leaves room in the footer for each tab's own keys.
        ("1", "show_tab('usernames')", ""),
        ("2", "show_tab('people')", ""),
    ]

    def __init__(self, store: ProfileStore | None = None, **usernames_options) -> None:
        super().__init__()
        self._store = store or ProfileStore()
        self._usernames_options = usernames_options

    def compose(self) -> ComposeResult:
        with TabbedContent(initial="usernames"):
            with TabPane("1 Search", id="usernames"):
                yield UsernamesTab(self._store, id="usernames-tab", **self._usernames_options)
            with TabPane("2 People", id="people"):
                opener_options = {
                    key: value
                    for key, value in self._usernames_options.items()
                    if key in ("opener", "many_opener", "settings_loader")
                }
                yield PeopleTab(self._store, id="people-tab", **opener_options)

    def on_focus(self) -> None:
        self._active_tab().focus()

    def _active_tab(self):
        active = self.query_one(TabbedContent).active
        return self.query_one(f"#{active}-tab")

    def action_show_tab(self, tab: str) -> None:
        self.query_one(TabbedContent).active = tab
        self.query_one(f"#{tab}-tab").focus()

    @on(TabbedContent.TabActivated)
    def _tab_activated(self, event: TabbedContent.TabActivated) -> None:
        if event.pane.id == "people":
            self.query_one("#people-tab", PeopleTab).reload()

    def receive(self, action: str, payload: str) -> None:
        people = self.query_one("#people-tab", PeopleTab)
        if action == "lookup":
            self.action_show_tab("usernames")
            self.query_one("#usernames-tab", UsernamesTab).prefill(payload, [])
        elif action == "show_profile":
            self.action_show_tab("people")
            people.reload(select=payload)
        elif action == "new_profile":
            self.action_show_tab("people")
            people.ask_new_person(payload)
        elif action == "add_link":
            self.action_show_tab("people")
            people.ask_add_link_to_person(payload)

    @on(LookUpPerson)
    def _look_up_person(self, event: LookUpPerson) -> None:
        self.action_show_tab("usernames")
        self.query_one("#usernames-tab", UsernamesTab).prefill(event.username, event.clues)
