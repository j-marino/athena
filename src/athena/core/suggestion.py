"""What a tool can offer to do with a piece of text."""

from dataclasses import dataclass
from typing import Literal

# Actions the TUI shell runs itself, without leaving the current page.
OPEN_URL = "open_url"
COPY = "copy"
MAX_PREVIEW_LENGTH = 2000


@dataclass(frozen=True)
class Suggestion:
    """One offer. Any other action is passed to the named tool's page through `receive`.

    An action of None means the suggestion only provides information in its preview.
    """

    tool: str
    title: str
    action: str | None = None
    payload: str = ""
    preview: str = ""
    confidence: Literal["high", "low"] = "high"
