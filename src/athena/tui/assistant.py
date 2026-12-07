"""The assistant: a panel beside the current tool that reacts to what you copy."""

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Static

from athena.core.sanitize import sanitize
from athena.core.suggestion import Suggestion
from athena.tui.suggestions import SuggestionList

WAITING_MESSAGE = "Copy something, or run a command in a terminal, to get suggestions."
MAX_SHOWN = 120


class AssistantPanel(Vertical):
    DEFAULT_CSS = """
    AssistantPanel {
        width: 34; height: 1fr; border: round $primary; padding: 0 1; display: none;
    }
    AssistantPanel:focus-within { border: round $accent; }
    AssistantPanel #assistant-text { height: auto; max-height: 4; color: $text-muted; }
    AssistantPanel #assistant-status { height: auto; max-height: 3; color: $text-muted; }
    """
    BINDINGS = [("escape", "app.leave_assistant", "Back")]

    def compose(self) -> ComposeResult:
        self.border_title = "Assistant"
        yield Static(WAITING_MESSAGE, id="assistant-text", markup=False)
        yield SuggestionList(id="assistant-suggestions")
        yield Static("", id="assistant-status", markup=False)

    def show_message(self, message: str) -> None:
        """Clear everything derived from the last text, then show a message."""
        self.query_one("#assistant-text", Static).update(message)
        self.query_one("#assistant-suggestions", SuggestionList).show([])
        self.show_status("")

    def show_suggestions(self, text: str, source: str, suggestions: list[Suggestion]) -> None:
        cleaned = " ".join(sanitize(text).split())
        if len(cleaned) > MAX_SHOWN:
            cleaned = cleaned[:MAX_SHOWN] + "..."
        self.query_one("#assistant-text", Static).update(f"{source}: {cleaned}")
        self.query_one("#assistant-suggestions", SuggestionList).show(suggestions)
        self.show_status("" if suggestions else "No suggestions for this.")

    def show_status(self, message: str) -> None:
        self.query_one("#assistant-status", Static).update(message)

    def focus_list(self) -> None:
        self.query_one("#assistant-suggestions", SuggestionList).focus_list()
