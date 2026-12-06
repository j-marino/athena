"""Small widgets shared between tool pages."""

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.geometry import Size
from textual.screen import ModalScreen
from textual.suggester import SuggestFromList
from textual.widget import Widget
from textual.widgets import Checkbox, Input, Label, Static


class Toggle(Checkbox):
    """A compact on/off option. Its box is empty when off, rather than differing only by colour."""

    def __init__(self, label: str, **kwargs) -> None:
        super().__init__(label, compact=True, **kwargs)

    def render(self) -> Content:
        # Textual pads the label on both sides, which would push a separator off centre.
        label = self._label.stylize_before(self.get_visual_style("toggle--label"))
        return Content.assemble(self._button, " ", label)

    def get_content_width(self, container: Size, viewport: Size) -> int:
        return super().get_content_width(container, viewport) - 1

    @property
    def BUTTON_INNER(self) -> str:  # noqa: N802 - overrides Textual's class constant
        return "X" if self.value else " "


class Option(Horizontal):
    """One entry in an OptionsPanel. Use it directly to group several widgets into one option."""

    DEFAULT_CSS = """
    Option { width: auto; height: 1; }
    """


class OptionSeparator(Static):
    """The divider between options. Its equal margins keep it centred between them."""

    DEFAULT_CSS = """
    OptionSeparator { width: 1; height: 1; margin: 0 2; color: $primary; }
    """

    def __init__(self) -> None:
        super().__init__("│", markup=False)


class OptionsPanel(Horizontal):
    """A titled row of options, with a separator added automatically between each one.

    with OptionsPanel():
        yield Toggle("OCR")
        with Option():
            yield Label("Delay")
            yield Input()
    """

    DEFAULT_CSS = """
    OptionsPanel { height: 3; }
    """

    def __init__(self, title: str = "Options", **kwargs) -> None:
        super().__init__(classes="panel", **kwargs)
        self.border_title = title
        self._has_option = False

    def compose_add_child(self, widget: Widget) -> None:
        if self._has_option:
            super().compose_add_child(OptionSeparator())
        self._has_option = True
        super().compose_add_child(widget if isinstance(widget, Option) else Option(widget))


class _Dialog(ModalScreen):
    DEFAULT_CSS = """
    _Dialog { align: center middle; }
    _Dialog > Vertical {
        width: 60; height: auto; max-width: 90%; padding: 1 2; border: round $accent;
        background: $surface;
    }
    _Dialog Label { width: 100%; margin-bottom: 1; }
    _Dialog Input { width: 100%; }
    """


class PromptDialog(_Dialog):
    """Asks for one line of text. Returns it, or None if cancelled with Esc."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, question: str, value: str = "", suggestions: list[str] | None = None):
        super().__init__()
        self._question = question
        self._value = value
        self._suggestions = suggestions or []

    def compose(self) -> ComposeResult:
        suggester = None
        if self._suggestions:
            suggester = SuggestFromList(self._suggestions, case_sensitive=False)
        with Vertical():
            yield Label(self._question, markup=False)
            yield Input(value=self._value, suggester=suggester, compact=True)

    @on(Input.Submitted)
    def _submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value.strip() or None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ConfirmDialog(_Dialog):
    """Asks a yes or no question. Returns True only for an explicit yes."""

    BINDINGS = [
        Binding("y", "answer(True)", "Yes"),
        Binding("n,escape", "answer(False)", "No"),
    ]

    def __init__(self, question: str):
        super().__init__()
        self._question = question

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(self._question, markup=False)
            yield Label("Press y for yes, or n to cancel.")

    def action_answer(self, answer: bool) -> None:
        self.dismiss(answer)
