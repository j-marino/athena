"""The steg tool's page in the TUI."""

from collections.abc import Callable, Iterator

from athena.core import clipboard
from athena.core.findings import Finding
from athena.tools.steg.scan import StegError, analyze_path
from athena.tui.analysis import AnalysisPane


class StegPane(AnalysisPane):
    TOOL_NAME = "steg"
    PANEL_TITLE = "Image, audio or video"
    PLACEHOLDER = "~/ctf/image.png"
    IDLE_MESSAGE = (
        "Press p to enter a file or folder. Files are never played or run, and recipes (r) run "
        "in a sandbox."
    )
    ERRORS = (StegError,)

    def __init__(
        self,
        analyzer: Callable[..., Iterator[Finding]] = analyze_path,
        copier: Callable[[str], None] = clipboard.copy,
    ) -> None:
        super().__init__(analyzer, copier)
