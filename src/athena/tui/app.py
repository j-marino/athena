"""The TUI shell: a sidebar of tools, with the selected tool's page beside it."""

from textual import events, on
from textual.app import App, ComposeResult
from textual.containers import Horizontal
from textual.widgets import ContentSwitcher, Footer, Header, OptionList
from textual.widgets.option_list import Option

from athena.core.registry import Discovery, discover
from athena.tui.pane import ToolPane

SIDEBAR_WIDTH = 24
SPACE_KEYS = ("space", "shift+space")


class AthenaApp(App[None]):
    TITLE = "Athena"
    ENABLE_COMMAND_PALETTE = False
    CSS = f"""
    #tools {{ width: {SIDEBAR_WIDTH}; height: 1fr; border: round $primary; }}
    #tools:focus {{ border: round $accent; }}
    #pages {{ width: 1fr; height: 1fr; }}
    """
    BINDINGS = [("q", "quit", "Quit")]

    def __init__(self, discovery: Discovery | None = None) -> None:
        super().__init__()
        self._discovery = discovery if discovery is not None else discover()
        self._failures = dict(self._discovery.failures)
        self._panes: dict[str, tuple[str, ToolPane]] = {}

    def compose(self) -> ComposeResult:
        for tool in self._discovery.tools:
            if tool.pane is None:
                continue
            try:
                self._panes[tool.name] = (tool.title, tool.pane())
            # A tool's page can fail in any way, and that shouldn't stop the other tools.
            except Exception as exc:
                self._failures[tool.name] = f"{type(exc).__name__}: {exc}"

        yield Header()
        with Horizontal():
            options = [Option(title, id=name) for name, (title, _pane) in self._panes.items()]
            sidebar = OptionList(*options, id="tools", markup=False)
            sidebar.border_title = "Tools"
            yield sidebar
            first = next(iter(self._panes), None)
            with ContentSwitcher(id="pages", initial=_page_id(first) if first else None):
                for name, (_title, pane) in self._panes.items():
                    pane.id = _page_id(name)
                    yield pane
        yield Footer()

    async def on_event(self, event: events.Event) -> None:
        # Terminals using the extended keyboard protocol, such as Konsole, can send space in a form
        # that Textual reads as having no character, so text fields would silently ignore it.
        if isinstance(event, events.Key) and event.key in SPACE_KEYS and event.character is None:
            event.character = " "
        await super().on_event(event)

    def on_mount(self) -> None:
        for name, reason in self._failures.items():
            self.notify(
                f"Couldn't load tool '{name}': {reason}", severity="error", markup=False, timeout=15
            )
        if self._panes:
            self.query_one("#tools", OptionList).highlighted = 0
            self._active_pane().focus()
        else:
            self.notify("No tools available.", severity="warning")

    @on(OptionList.OptionHighlighted, "#tools")
    def _show_highlighted_tool(self, event: OptionList.OptionHighlighted) -> None:
        self.query_one("#pages", ContentSwitcher).current = _page_id(event.option.id)

    @on(OptionList.OptionSelected, "#tools")
    def _enter_selected_tool(self, event: OptionList.OptionSelected) -> None:
        self.query_one("#pages", ContentSwitcher).current = _page_id(event.option.id)
        self._active_pane().focus()

    def _active_pane(self) -> ToolPane:
        return self.query_one("#pages", ContentSwitcher).visible_content


def _page_id(tool_name: str) -> str:
    return f"tool-{tool_name}"
