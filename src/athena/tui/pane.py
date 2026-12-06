"""The base class for a tool's page in the TUI."""

from textual.containers import Vertical


class ToolPane(Vertical, can_focus=True):
    """A tool's page. Its BINDINGS are active while it's selected, and appear in the footer."""

    DEFAULT_CSS = """
    ToolPane { height: 1fr; width: 1fr; }
    """
