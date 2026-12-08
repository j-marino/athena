"""A list of suggestions with a preview, shared by the assistant and text-analysis tools."""

from collections.abc import Callable

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.widgets import Button, Input, OptionList, Static
from textual.widgets.option_list import Option as ListOption

from athena.core import flag_notes
from athena.core.cli_assist import TOOL as TERMINAL_ASSIST
from athena.core.sanitize import sanitize
from athena.core.suggestion import COPY, MAX_PREVIEW_LENGTH, Suggestion
from athena.tui.pane import RunInSandbox, RunSuggestion, ToolPane

RUN_NOTE = "Press Run, or x, to run it in the sandbox. Enter copies it."
COPY_ONLY_NOTE = (
    "Enter copies it. Athena won't run this one for you, because it needs more than the sandbox "
    "allows, like the network, your own files or root."
)


def clean_preview(text: str) -> str:
    cleaned = sanitize(text)
    if len(cleaned) > MAX_PREVIEW_LENGTH:
        return cleaned[:MAX_PREVIEW_LENGTH] + "\n..."
    return cleaned


class SuggestionList(Vertical):
    DEFAULT_CSS = """
    SuggestionList { height: 1fr; }
    SuggestionList OptionList { height: 1fr; border: none; padding: 0; }
    SuggestionList .suggestion-preview-box { height: 1fr; border-top: solid $primary; }
    SuggestionList #suggestion-run { width: 100%; display: none; }
    """
    BINDINGS = [Binding("x", "run", "Run", show=False)]

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._suggestions: list[Suggestion] = []
        self._current: Suggestion | None = None

    def compose(self) -> ComposeResult:
        yield OptionList(markup=False)
        yield Button("Run in sandbox", id="suggestion-run", variant="success", compact=True)
        with VerticalScroll(classes="suggestion-preview-box"):
            yield Static("", classes="suggestion-preview", markup=False)

    def show(self, suggestions: list[Suggestion]) -> None:
        self._suggestions = suggestions
        self._current = None
        self.query_one("#suggestion-run", Button).display = False
        options = self.query_one(OptionList)
        options.clear_options()
        options.add_options(
            [ListOption(sanitize(_label(suggestion))) for suggestion in suggestions]
        )
        if suggestions:
            options.highlighted = 0
            self._preview(suggestions[0])
        else:
            self.query_one(".suggestion-preview", Static).update("")

    def focus_list(self) -> None:
        self.query_one(OptionList).focus()

    def _preview(self, suggestion: Suggestion) -> None:
        self._current = suggestion
        self.query_one("#suggestion-run", Button).display = bool(suggestion.runs)
        self.query_one(".suggestion-preview", Static).update(clean_preview(_described(suggestion)))

    def action_run(self) -> None:
        if self._current is not None and self._current.runs:
            self.post_message(RunInSandbox(self._current))

    @on(Button.Pressed, "#suggestion-run")
    def _run_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.action_run()

    @on(OptionList.OptionHighlighted)
    def _highlighted(self, event: OptionList.OptionHighlighted) -> None:
        event.stop()
        # This can arrive after the list has been replaced, so the index may no longer be valid.
        if event.option_index < len(self._suggestions):
            self._preview(self._suggestions[event.option_index])

    @on(OptionList.OptionSelected)
    def _selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        if event.option_index < len(self._suggestions):
            self.post_message(RunSuggestion(self._suggestions[event.option_index]))


def _label(suggestion: Suggestion) -> str:
    marked = f"{suggestion.title} [can run]" if suggestion.runs else suggestion.title
    return f"Maybe: {marked}" if suggestion.confidence == "low" else marked


def _described(suggestion: Suggestion) -> str:
    """The preview. For a command from the assistant, you also see exactly what it is first."""
    if suggestion.tool != TERMINAL_ASSIST or suggestion.action != COPY:
        return suggestion.preview
    note = RUN_NOTE if suggestion.runs else COPY_ONLY_NOTE
    text = f"{suggestion.preview}\n\n{note}\n\n{suggestion.payload}"
    flags = flag_notes.script_notes(suggestion.payload) if flag_notes.enabled() else []
    if flags:
        text += "\n\n" + "\n".join(str(flag) for flag in flags)
    return text


class TextAnalysisPane(ToolPane):
    """A page for tools that work on pasted text, using the same suggestions as the assistant."""

    DEFAULT_CSS = """
    TextAnalysisPane #analysis-input-panel { height: 3; }
    TextAnalysisPane #analysis-input { width: 1fr; }
    TextAnalysisPane #analysis-results-panel { height: 1fr; }
    TextAnalysisPane #analysis-status { height: auto; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [("i", "edit_text", "Enter text"), ("escape", "leave_input", "")]
    PLACEHOLDER = "Paste some text"

    def __init__(self, suggest: Callable[[str], list[Suggestion]], intro: str = "") -> None:
        super().__init__()
        self._suggest = suggest
        self._intro = intro

    def compose(self) -> ComposeResult:
        with Vertical(id="analysis-input-panel", classes="panel") as panel:
            panel.border_title = "Text"
            yield Input(placeholder=self.PLACEHOLDER, id="analysis-input", compact=True)
        with Vertical(id="analysis-results-panel", classes="panel") as results:
            results.border_title = "Results"
            yield SuggestionList(id="analysis-results")
        intro = f"{self._intro} " if self._intro else ""
        yield Static(f"{intro}Press i to enter text.", id="analysis-status", markup=False)

    def action_edit_text(self) -> None:
        self.query_one("#analysis-input", Input).focus()

    def action_leave_input(self) -> None:
        self.focus()

    def receive(self, action: str, payload: str) -> None:
        self.query_one("#analysis-input", Input).value = payload
        self._analyze(payload)

    @on(Input.Submitted, "#analysis-input")
    def _submitted(self, event: Input.Submitted) -> None:
        self._analyze(event.value)

    @work(thread=True, exclusive=True, group="text-analysis")
    def _analyze(self, text: str) -> None:
        suggestions = self._suggest(text)
        self.app.call_from_thread(self._show, suggestions)

    def _show(self, suggestions: list[Suggestion]) -> None:
        results = self.query_one("#analysis-results", SuggestionList)
        results.show(suggestions)
        if suggestions:
            results.focus_list()
        message = "Press Enter on a result to use it." if suggestions else "Nothing recognised."
        self.query_one("#analysis-status", Static).update(message)
