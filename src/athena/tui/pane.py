"""The base class for a tool's page in the TUI."""

from textual.containers import Vertical
from textual.message import Message

from athena.core.suggestion import Suggestion


class RunSuggestion(Message):
    """Asks the shell to carry out a suggestion."""

    def __init__(self, suggestion: Suggestion) -> None:
        super().__init__()
        self.suggestion = suggestion


class RunInSandbox(Message):
    """A person pressed Run on a suggestion, to run it in the sandbox."""

    def __init__(self, suggestion: Suggestion) -> None:
        super().__init__()
        self.suggestion = suggestion


class ShareText(Message):
    """Offers text to the assistant, as if it had been copied."""

    def __init__(self, text: str, source: str) -> None:
        super().__init__()
        self.text = text
        self.source = source


class ToolPane(Vertical, can_focus=True):
    """A tool's page. Its BINDINGS are active while it's selected, and appear in the footer.

    Give containers the `panel` class, with a `border_title`, to match the rest of the TUI.
    """

    DEFAULT_CSS = """
    ToolPane { height: 1fr; width: 1fr; }
    ToolPane .panel { border: round $primary; padding: 0 1; }
    ToolPane .panel:focus-within { border: round $accent; }
    """

    def receive(self, action: str, payload: str) -> None:
        """Carry out a suggestion made by this tool. The page has already been switched to."""

    def share(self, text: str, source: str) -> None:
        """Offer text to the assistant, which ignores it while switched off."""
        self.post_message(ShareText(text, source))
