"""The CTF tool's page in the TUI."""

from collections.abc import Callable, Iterator

from textual.widgets import Input

from athena.core import clipboard
from athena.core.findings import Finding
from athena.tools.ctf.scan import ScanError, analyze_path
from athena.tui.analysis import AnalysisPane


class CtfPane(AnalysisPane):
    BINDINGS = [("f", "edit_prefix", "Prefix")]
    TOOL_NAME = "ctf"
    PANEL_TITLE = "Challenge"
    IDLE_MESSAGE = (
        "Press p to enter a file or folder. Challenge files are never run, and recipes (r) run "
        "in a sandbox."
    )
    HAS_FLAG_PREFIX = True
    ERRORS = (ScanError,)

    def __init__(
        self,
        analyzer: Callable[..., Iterator[Finding]] = analyze_path,
        copier: Callable[[str], None] = clipboard.copy,
    ) -> None:
        super().__init__(analyzer, copier)

    def action_edit_prefix(self) -> None:
        self._part("prefix", Input).focus()
        self._status("Type this competition's flag prefix, like MYCTF, then press Enter.")
