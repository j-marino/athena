"""Choose a learning resource to open in your browser."""

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Label, OptionList, Static
from textual.widgets.option_list import Option

from athena.core.learning import Resource


class LearnDialog(ModalScreen[str | None]):
    """Returns the chosen link, or None. Nothing is opened until you press Enter."""

    DEFAULT_CSS = """
    LearnDialog { align: center middle; }
    LearnDialog > Vertical {
        width: 90; max-width: 95%; height: auto; padding: 0 1; border: round $accent;
        background: $surface;
    }
    LearnDialog OptionList { height: auto; max-height: 10; border: none; }
    LearnDialog #why { height: auto; margin: 1 0; }
    LearnDialog .hint { color: $text-muted; }
    """
    BINDINGS = [Binding("escape", "close", "Close")]

    def __init__(self, title: str, resources: list[Resource]) -> None:
        super().__init__()
        self._title = title
        self._resources = resources

    def compose(self) -> ComposeResult:
        with Vertical() as box:
            box.border_title = self._title
            yield OptionList(
                *(Option(f"{item.title} ({item.site})") for item in self._resources),
                markup=False,
            )
            yield Static("", id="why", markup=False)
            yield Label("Enter opens it in your browser. Esc closes.", classes="hint")

    def on_mount(self) -> None:
        options = self.query_one(OptionList)
        options.highlighted = 0
        options.focus()

    @on(OptionList.OptionHighlighted)
    def _preview(self, event: OptionList.OptionHighlighted) -> None:
        item = self._resources[event.option_index]
        self.query_one("#why", Static).update(f"{item.why}\n{item.url}")

    @on(OptionList.OptionSelected)
    def _chosen(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(self._resources[event.option_index].url)

    def action_close(self) -> None:
        self.dismiss(None)
