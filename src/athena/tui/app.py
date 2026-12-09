"""The TUI shell: a sidebar of tools, the selected tool's page, and an optional assistant."""

import asyncio
import time
from collections.abc import AsyncIterator, Callable

from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import ContentSwitcher, Footer, OptionList, Static
from textual.worker import get_current_worker

from athena.core import browser, cli_assist, clipboard, recipes, settings, terminal
from athena.core.clipboard import ClipboardChange, ClipboardError, watch_clipboard
from athena.core.disclaimer import DISCLAIMER
from athena.core.registry import Discovery, discover
from athena.core.suggestion import COPY, OPEN_URL, Suggestion
from athena.tui.assistant import WAITING_MESSAGE, AssistantPanel, RunDialog
from athena.tui.pane import RunInSandbox, RunSuggestion, ShareText, ToolPane
from athena.tui.sidebar import Owner, Page, Sidebar, arrange, installed_owners
from athena.tui.themes import ThemeDialog, apply_saved_theme
from athena.tui.welcome import WelcomePane

SIDEBAR_WIDTH = 24
# The groups a person folded away, remembered between runs.
FOLDED_SETTING = "sidebar_folded"
SPACE_KEYS = ("space", "shift+space")
# While an arrow key is held in the sidebar, the page only changes once the highlight has rested
# this long.
SETTLE_SECONDS = 0.08


class AthenaApp(App[None]):
    TITLE = "Athena"
    ENABLE_COMMAND_PALETTE = False
    CSS = f"""
    #tools {{ width: {SIDEBAR_WIDTH}; height: 1fr; border: round $primary; }}
    #tools:focus {{ border: round $accent; }}
    #pages {{ width: 1fr; height: 1fr; }}
    #disclaimer {{ height: 1; padding: 0 1; color: $text-muted; text-align: center; }}
    """
    BINDINGS = [
        ("A", "assistant", "Assistant"),
        ("q", "quit", "Quit"),
        # Not in the footer, to leave room for each page's keys. The welcome page mentions it.
        Binding("T", "themes", "Colour scheme", show=False),
    ]

    def __init__(
        self,
        discovery: Discovery | None = None,
        assist: bool = False,
        watcher: Callable[[], AsyncIterator[ClipboardChange]] = watch_clipboard,
        opener: Callable[[str], None] = browser.open_url,
        copier: Callable[[str], None] = clipboard.copy,
        welcome: bool = False,
        start: tuple[str, str, str] | None = None,
        sections: list[str] | None = None,
        theme: str | None = None,
        terminal_watcher: Callable[[], object] | None = None,
        owners: list[Owner] | None = None,
    ) -> None:
        super().__init__()
        self._discovery = discovery if discovery is not None else discover()
        # Recipe folders that aren't a tool become sections of their own.
        if sections is None:
            sections = recipes.section_names() if discovery is None else []
        self._sections = sections
        self._owners = owners
        self._requested_theme = theme
        self._wanted_page: str | None = None
        self._switch_waiting = False
        self._settle_timer = None
        # Pages built but hidden when the theme last changed. Each is restyled when next shown.
        self._stale_pages: set[str] = set()
        # Watches the commands you run in your own terminals, through the shell hook.
        self._terminal_watcher = terminal_watcher or terminal.Watcher
        self._terminal_given = terminal_watcher is not None
        self._session = cli_assist.Session()
        self._failures = dict(self._discovery.failures)
        self._panes: dict[str, tuple[str, ToolPane]] = {}
        self._assist = assist
        self._watcher = watcher
        self._opener = opener
        self._copier = copier
        self._welcome = welcome
        # A tool, action and value to carry out on opening, like a chosen suggestion.
        self._start = start

    def compose(self) -> ComposeResult:
        if self._welcome:
            self._panes["welcome"] = ("Welcome", WelcomePane(self._discovery.tools))
        for tool in self._discovery.tools:
            if tool.pane is None:
                continue
            try:
                self._panes[tool.name] = (tool.title, tool.pane())
            # A tool's page can fail in any way, and that shouldn't stop the other tools.
            except Exception as exc:
                self._failures[tool.name] = f"{type(exc).__name__}: {exc}"
        section_pages = set()
        if self._sections:
            from athena.tui.recipes_ui import RecipePane

            for name in self._sections:
                if name not in self._panes and recipes.valid_section_name(name):
                    self._panes[name] = (recipes.section_title(name), RecipePane(name))
                    section_pages.add(name)

        yield Static(DISCLAIMER, id="disclaimer", markup=False)
        with Horizontal():
            sidebar = self._build_sidebar(section_pages)
            yield sidebar
            first = sidebar.first_page()
            for name, (_title, pane) in self._panes.items():
                pane.id = _page_id(name)
            # Only the first page is built now. The others are built the first time they're
            # shown, which keeps startup and theme changes fast: hidden pages cost nothing.
            with ContentSwitcher(id="pages", initial=_page_id(first) if first else None):
                if first:
                    yield self._panes[first][1]
            yield AssistantPanel(id="assistant")
        yield Footer()

    def _build_sidebar(self, section_pages: set[str]) -> Sidebar:
        pages = [Page(name, title) for name, (title, _pane) in self._panes.items()]
        welcome = [page for page in pages if page.name == "welcome"]
        rest = [page for page in pages if page.name != "welcome"]
        owners = self._owners if self._owners is not None else installed_owners()
        groups = arrange(rest, owners, section_pages)
        if welcome:
            groups = arrange(welcome, []) + groups
        folded = settings.get(FOLDED_SETTING, [])
        if not isinstance(folded, list):
            folded = []
        sidebar = Sidebar(groups, [name for name in folded if isinstance(name, str)], id="tools")
        sidebar.border_title = "Tools"
        return sidebar

    @on(Sidebar.Folded)
    def _remember_folded(self, event: Sidebar.Folded) -> None:
        settings.set_value(FOLDED_SETTING, sorted(event.folded))

    async def on_event(self, event: events.Event) -> None:
        # Terminals using the extended keyboard protocol, such as Konsole, can send space in a form
        # that Textual reads as having no character, so text fields would silently ignore it.
        if isinstance(event, events.Key) and event.key in SPACE_KEYS and event.character is None:
            event.character = " "
        await super().on_event(event)

    def on_mount(self) -> None:
        for name, reason in apply_saved_theme(self, self._requested_theme).items():
            self.notify(f"Couldn't use theme {name}: {reason}", severity="warning", markup=False)
        for name, reason in self._failures.items():
            self.notify(
                f"Couldn't load tool '{name}': {reason}", severity="error", markup=False, timeout=15
            )
        if self._panes:
            sidebar = self.query_one("#tools", Sidebar)
            sidebar.show_page(sidebar.first_page())
            if self._welcome:
                sidebar.focus()
            else:
                self._active_pane().focus()
        else:
            self.notify("No tools available.", severity="warning")
        if self._assist:
            # After the first refresh, so that the panel's own widgets exist by then.
            self.call_after_refresh(self._start_assistant)
        if self._start:
            tool, action, payload = self._start
            self.call_after_refresh(self._send_to_tool, Suggestion(tool, "", action, payload))

    @on(OptionList.OptionHighlighted, "#tools")
    def _show_highlighted_tool(self, event: OptionList.OptionHighlighted) -> None:
        # Drawing a page costs 20 to 150 ms, which is longer than a held key takes to repeat. So
        # one press shows its page at once, but while a key is held only the highlight moves,
        # and the page it stops on is drawn when it rests.
        self._wanted_page = event.option.id
        if self._settle_timer is not None:
            self._settle_timer.stop()
            self._settle_timer = None
        if event.option_list.held:
            self._settle_timer = self.set_timer(SETTLE_SECONDS, self._settled)
        elif not self._switch_waiting:
            self._switch_waiting = True
            self.call_later(self._switch_to_wanted)

    def _settled(self) -> None:
        self._settle_timer = None
        if not self._switch_waiting:
            self._switch_waiting = True
            self.call_later(self._switch_to_wanted)

    async def _switch_to_wanted(self) -> None:
        self._switch_waiting = False
        if self._wanted_page:
            await self._show_page(self._wanted_page)

    async def _show_page(self, name: str) -> ToolPane:
        """Show a tool's page, building it first if it's the first time."""
        pages = self.query_one("#pages", ContentSwitcher)
        pane = self._panes[name][1]
        if not pane.is_attached:
            await pages.mount(pane)
        elif name in self._stale_pages:
            self.stylesheet.update(pane)
        self._stale_pages.discard(name)
        pages.current = _page_id(name)
        return pane

    def refresh_css(self, animate: bool = True) -> None:
        """Restyle for a new theme, leaving out pages that are built but hidden.

        Restyling costs about 0.6 ms a widget, so with every page built a theme took about 300 ms.
        Hidden pages are restyled when they're next shown instead (see _show_page).
        """
        hidden = {
            name: pane
            for name, (_title, pane) in self._panes.items()
            if pane.is_attached and not pane.display
        }
        if not hidden:
            super().refresh_css(animate)
            return
        skip = {id(pane) for pane in hidden.values()}
        stylesheet = self.stylesheet
        update = stylesheet.update

        def visible_only(root, animate: bool = False) -> None:
            stylesheet.update_nodes(list(_walk_skipping(root, skip)), animate=animate)

        stylesheet.update = visible_only
        try:
            super().refresh_css(animate)
        finally:
            stylesheet.update = update
        self._stale_pages.update(hidden)

    @on(OptionList.OptionSelected, "#tools")
    async def _enter_selected_tool(self, event: OptionList.OptionSelected) -> None:
        self._wanted_page = event.option.id
        pane = await self._show_page(event.option.id)
        pane.focus()

    def _active_pane(self) -> ToolPane:
        return self.query_one("#pages", ContentSwitcher).visible_content

    def action_themes(self) -> None:
        self.push_screen(ThemeDialog())

    def action_assistant(self) -> None:
        """Turn the assistant on, move to it if it's already on, or turn it off from inside it."""
        panel = self.query_one("#assistant", AssistantPanel)
        if not panel.display:
            self._start_assistant()
            panel.focus_list()
        elif panel.has_focus_within:
            self._stop_assistant()
        else:
            panel.focus_list()

    def action_leave_assistant(self) -> None:
        if self._panes:
            self._active_pane().focus()

    def _start_assistant(self) -> None:
        panel = self.query_one("#assistant", AssistantPanel)
        panel.display = True
        panel.show_message(WAITING_MESSAGE)
        self._watch_clipboard()
        self._watch_terminal()

    def _stop_assistant(self) -> None:
        self.workers.cancel_group(self, "assistant")
        panel = self.query_one("#assistant", AssistantPanel)
        # Nothing copied is kept once the assistant is off.
        panel.show_message(WAITING_MESSAGE)
        panel.display = False
        self.action_leave_assistant()

    @work(exclusive=True, group="assistant")
    async def _watch_clipboard(self) -> None:
        panel = self.query_one("#assistant", AssistantPanel)
        try:
            async for change in self._watcher():
                if change.text is None:
                    panel.show_message(change.skipped or WAITING_MESSAGE)
                else:
                    await self._analyze(change.text, "Copied")
        except ClipboardError as exc:
            panel.show_message(str(exc))

    @work(thread=True, group="assistant")
    def _watch_terminal(self) -> None:
        worker = get_current_worker()
        if not self._terminal_given and not terminal.installed_shells():
            # Without the hook no shell sends anything, so there's nothing to watch.
            self.call_from_thread(
                self._terminal_hint,
                "To see your terminal commands here, run 'athena assist install', then turn "
                "the assistant off and on.",
            )
            return
        try:
            watcher = self._terminal_watcher()
            with watcher:
                while not worker.is_cancelled:
                    for command in watcher.read():
                        suggestions = cli_assist.suggest(command, self._session)
                        suggestions += self._collect_suggestions(command.text)
                        # Last, so a tip never takes a real idea's place.
                        suggestions += cli_assist.folder_hints(command, self._session)
                        source = f"Ran (exit {command.exit_code})" if command.failed else "Ran"
                        self.call_from_thread(
                            self._show_terminal, command.text, source, suggestions
                        )
                    time.sleep(0.3)
        except (terminal.TerminalError, OSError) as exc:
            self.call_from_thread(self._terminal_hint, f"Terminal commands: {exc}")

    def _show_terminal(self, text: str, source: str, suggestions: list[Suggestion]) -> None:
        panel = self.query_one("#assistant", AssistantPanel)
        if panel.display:
            panel.show_suggestions(text, source, suggestions)

    def _terminal_hint(self, message: str) -> None:
        panel = self.query_one("#assistant", AssistantPanel)
        if panel.display:
            panel.show_status(message)

    async def _analyze(self, text: str, source: str) -> None:
        suggestions = await asyncio.to_thread(self._collect_suggestions, text)
        panel = self.query_one("#assistant", AssistantPanel)
        panel.show_suggestions(text, source, suggestions)

    def _collect_suggestions(self, text: str) -> list[Suggestion]:
        suggestions: list[Suggestion] = []
        for tool in self._discovery.tools:
            if tool.suggest is None:
                continue
            try:
                suggestions.extend(tool.suggest(text))
            # A tool's detector can fail in any way, and the others should still get to run.
            except Exception:
                continue
        return sorted(suggestions, key=lambda suggestion: suggestion.confidence == "low")

    @on(ShareText)
    async def _text_shared(self, event: ShareText) -> None:
        if self.query_one("#assistant", AssistantPanel).display:
            await self._analyze(event.text, event.source)

    @on(RunSuggestion)
    async def _run_suggestion(self, event: RunSuggestion) -> None:
        suggestion = event.suggestion
        panel = self.query_one("#assistant", AssistantPanel)
        try:
            if suggestion.action == OPEN_URL:
                self._opener(suggestion.payload)
                panel.show_status("Opened in your browser.")
            elif suggestion.action == COPY:
                self._copier(suggestion.payload)
                panel.show_status("Copied.")
            elif suggestion.action is not None:
                await self._send_to_tool(suggestion)
        except (browser.BrowserError, ClipboardError) as exc:
            panel.show_status(str(exc))

    @on(RunInSandbox)
    def _run_in_sandbox(self, event: RunInSandbox) -> None:
        self.push_screen(RunDialog(event.suggestion))

    async def _send_to_tool(self, suggestion: Suggestion) -> None:
        if suggestion.tool not in self._panes:
            self.query_one("#assistant", AssistantPanel).show_status("That tool isn't available.")
            return
        self.query_one("#tools", Sidebar).show_page(suggestion.tool)
        self._wanted_page = suggestion.tool
        pane = await self._show_page(suggestion.tool)
        pane.focus()
        pane.receive(suggestion.action, suggestion.payload)


def _walk_skipping(root, skip: set[int]):
    """Every node under root, depth first, leaving out the children of the nodes in skip."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        if id(node) not in skip:
            stack.extend(reversed(node.children))


def _page_id(tool_name: str) -> str:
    return f"tool-{tool_name}"
