"""The assistant: a panel beside the current tool that reacts to what you copy."""

import threading

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Label, Static

from athena.core import cli_assist
from athena.core.findings import KIND_LABELS, Finding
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
        self.show_status("" if suggestions else "No new suggestions for this.")

    def show_status(self, message: str) -> None:
        self.query_one("#assistant-status", Static).update(message)

    def focus_list(self) -> None:
        self.query_one("#assistant-suggestions", SuggestionList).focus_list()


class RunDialog(ModalScreen[None]):
    """Runs a suggestion in the sandbox and shows what it printed. Esc stops it and closes."""

    DEFAULT_CSS = """
    RunDialog { align: center middle; }
    RunDialog > Vertical {
        width: 90%; height: 85%; padding: 0 1; border: round $accent; background: $surface;
    }
    RunDialog #run-box { height: 1fr; border: round $primary; padding: 0 1; }
    RunDialog #run-status { height: auto; color: $text-muted; }
    """
    BINDINGS = [Binding("escape", "close", "Close")]

    def __init__(self, suggestion: Suggestion) -> None:
        super().__init__()
        self._suggestion = suggestion
        self._stop = threading.Event()
        self._lines: list[str] = []

    def compose(self) -> ComposeResult:
        with Vertical() as box:
            box.border_title = sanitize(self._suggestion.title)
            with VerticalScroll(id="run-box"):
                yield Static("", id="run-output", markup=False)
            yield Label(
                "Running in the sandbox: no network, no access to your files. Esc stops it.",
                id="run-status",
                markup=False,
            )

    def on_mount(self) -> None:
        self._run()

    def on_unmount(self) -> None:
        self._stop.set()

    @work(thread=True, exclusive=True)
    def _run(self) -> None:
        for finding in cli_assist.run_suggestion(self._suggestion, self._stop):
            self.app.call_from_thread(self._add, finding)
        if not self._stop.is_set():
            self.app.call_from_thread(self._finished)

    def _add(self, finding: Finding) -> None:
        label = f"[{KIND_LABELS[finding.kind]}]"
        self._lines += [f"{label} {sanitize(finding.title)}", sanitize(finding.detail), ""]
        self._lines += [f"Saved: {sanitize(path)}" for path in finding.files[:10]]
        self.query_one("#run-output", Static).update("\n".join(self._lines))

    def _finished(self) -> None:
        self.query_one("#run-status", Label).update("Finished. Esc closes.")

    def action_close(self) -> None:
        self._stop.set()
        self.dismiss(None)
