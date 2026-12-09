"""The ask tool's page, called Ask a question in the sidebar."""

from textual import on, work
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.widgets import Input, Static

from athena.tools.ask.answering import respond
from athena.tui.pane import ToolPane


class AskPane(ToolPane):
    DEFAULT_CSS = """
    AskPane #ask-input-panel { height: 3; }
    AskPane #ask-box { height: 1fr; }
    """
    BINDINGS = [("i", "edit", "Ask"), ("escape", "leave", "")]

    def compose(self) -> ComposeResult:
        with Vertical(id="ask-input-panel", classes="panel") as panel:
            panel.border_title = "Your question"
            yield Input(
                placeholder="Like: who can ssh into my laptop", id="ask-input", compact=True
            )
        with VerticalScroll(id="ask-box", classes="panel") as box:
            box.border_title = "Answer"
            yield Static(
                "Press i, then ask in plain English. It's matched to written answers, without AI.",
                id="ask-output",
                markup=False,
            )

    def action_edit(self) -> None:
        self.query_one("#ask-input", Input).focus()

    def action_leave(self) -> None:
        self.focus()

    @on(Input.Submitted, "#ask-input")
    def _asked(self, event: Input.Submitted) -> None:
        self.query_one("#ask-output", Static).update("Checking...")
        self._answer(event.value)

    @work(thread=True, exclusive=True)
    def _answer(self, question: str) -> None:
        # Answers can run the machine's checks, which take a moment.
        lines, _data, _code = respond(question)
        text = "\n".join(" " * indent + line for indent, line, _style in lines)
        self.app.call_from_thread(self.query_one("#ask-output", Static).update, text)
