"""The base class for a tool's page in the TUI."""

from textual.containers import Vertical


class ToolPane(Vertical, can_focus=True):
    """A tool's page. Its BINDINGS are active while it's selected, and appear in the footer.

    Give containers the `panel` class, with a `border_title`, to match the rest of the TUI.
    """

    DEFAULT_CSS = """
    ToolPane { height: 1fr; width: 1fr; }
    ToolPane .panel { border: round $primary; padding: 0 1; }
    ToolPane .panel:focus-within { border: round $accent; }
    """
