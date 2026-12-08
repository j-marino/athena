"""The TUI shell: a sidebar of tools, the selected tool's page, and an optional assistant."""

import asyncio
import time
from collections.abc import AsyncIterator, Callable

from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import ContentSwitcher, Footer, OptionList, Static
from textual.widgets.option_list import Option
from textual.worker import get_current_worker

from athena.core import browser, cli_assist, clipboard, recipes, terminal
from athena.core.clipboard import ClipboardChange, ClipboardError, watch_clipboard
from athena.core.disclaimer import DISCLAIMER
from athena.core.registry import Discovery, discover
from athena.core.suggestion import COPY, OPEN_URL, Suggestion
from athena.tui.assistant import WAITING_MESSAGE, AssistantPanel, RunDialog
from athena.tui.pane import RunInSandbox, RunSuggestion, ShareText, ToolPane
from athena.tui.themes import ThemeDialog, apply_saved_theme
from athena.tui.welcome import WelcomePane
from athena.tui.widgets import PromptDialog

SIDEBAR_WIDTH = 24
SPACE_KEYS = ("space", "shift+space")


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
    ) -> None:
        super().__init__()
        self._discovery = discovery if discovery is not None else discover()
        # Recipe folders that aren't a tool become sections of their own.
        if sections is None:
            sections = recipes.section_names() if discovery is None else []
        self._sections = sections
        self._requested_theme = theme
        self._wanted_page: str | None = None
        self._switch_waiting = False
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
        if self._sections:
            from athena.tui.recipes_ui import RecipePane

            for name in self._sections:
                if name not in self._panes and recipes.valid_section_name(name):
                    self._panes[name] = (recipes.section_title(name), RecipePane(name))

        yield Static(DISCLAIMER, id="disclaimer", markup=False)
        with Horizontal():
            options = [Option(title, id=name) for name, (title, _pane) in self._panes.items()]
            sidebar = OptionList(*options, id="tools", markup=False)
            sidebar.border_title = "Tools"
            yield sidebar
            first = next(iter(self._panes), None)
            for name, (_title, pane) in self._panes.items():
                pane.id = _page_id(name)
            # Only the first page is built now. The others are built the first time they're
            # shown, which keeps startup and theme changes fast: hidden pages cost nothing.
            with ContentSwitcher(id="pages", initial=_page_id(first) if first else None):
                if first:
                    yield self._panes[first][1]
            yield AssistantPanel(id="assistant")
        yield Footer()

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
            sidebar = self.query_one("#tools", OptionList)
            sidebar.highlighted = 0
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
        # Holding an arrow key moves through many tools. Only the one it stops on is drawn:
        # the switch waits until the keys already waiting have been handled.
        self._wanted_page = event.option.id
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
        pages.current = _page_id(name)
        return pane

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

    def _save_recipe(self, text: str) -> None:
        def answered(name: str | None) -> None:
            if not name:
                return
            section, _, recipe = name.strip().rpartition("/")
            section = section or "ctf"
            panel = self.query_one("#assistant", AssistantPanel)
            if not recipes.valid_section_name(section) or not recipes.valid_recipe_name(recipe):
                panel.show_status("Use section/name, like ctf/my-steps.")
                return
            file = recipes.user_dir() / section / f"{recipe}{recipes.SUFFIX}"
            if file.exists():
                panel.show_status(f"{file} already exists, so it wasn't changed.")
                return
            try:
                recipes.parse(text, file, section, builtin=False)
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(text + "\n", encoding="utf-8")
            except (recipes.RecipeError, OSError) as exc:
                panel.show_status(f"Couldn't save it: {exc}")
                return
            panel.show_status(f"Saved {file}. Press r on its page to edit it.")

        self.push_screen(PromptDialog("Save the recipe as section/name:", "ctf/my-steps"), answered)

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
            elif suggestion.action == cli_assist.SAVE_RECIPE:
                self._save_recipe(suggestion.payload)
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
        names = list(self._panes)
        if suggestion.tool not in names:
            self.query_one("#assistant", AssistantPanel).show_status("That tool isn't available.")
            return
        self.query_one("#tools", OptionList).highlighted = names.index(suggestion.tool)
        self._wanted_page = suggestion.tool
        pane = await self._show_page(suggestion.tool)
        pane.focus()
        pane.receive(suggestion.action, suggestion.payload)


def _page_id(tool_name: str) -> str:
    return f"tool-{tool_name}"
