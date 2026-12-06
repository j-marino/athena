"""A list of suggestions with a preview, shared by the assistant and text-analysis tools."""

from collections.abc import Callable

from textual import on, work
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option as ListOption

from athena.core.sanitize import sanitize
from athena.core.suggestion import MAX_PREVIEW_LENGTH, Suggestion
from athena.tui.pane import RunSuggestion, ToolPane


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
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._suggestions: list[Suggestion] = []

    def compose(self) -> ComposeResult:
        yield OptionList(markup=False)
        with VerticalScroll(classes="suggestion-preview-box"):
            yield Static("", classes="suggestion-preview", markup=False)

    def show(self, suggestions: list[Suggestion]) -> None:
        self._suggestions = suggestions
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
        self.query_one(".suggestion-preview", Static).update(clean_preview(suggestion.preview))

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
    return f"Maybe: {suggestion.title}" if suggestion.confidence == "low" else suggestion.title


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
