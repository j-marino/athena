"""The contract between a tool and the rest of Athena."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from athena.core.suggestion import Suggestion

if TYPE_CHECKING:
    import typer

    from athena.tui.pane import ToolPane


@dataclass(frozen=True)
class Tool:
    """Describes a tool. Each tool package exposes one of these as `TOOL`.

    `cli`, `pane` and `suggest` are optional. Keep a tool's heavier imports inside them, so they
    only happen when needed.

    `suggest` tells the assistant what the tool could do with some text. It must be fast and local:
    it can't use the network, because it runs on everything you copy.
    """

    name: str  # Must match the tool's folder name. Also its CLI command.
    # Shown in the TUI sidebar, so it must fit there. It is only for display: anything saved or
    # looked up, like folded groups, progress files and suggestions, uses `name`.
    title: str
    description: str  # Shown in CLI help.
    cli: Callable[[], typer.Typer] | None = None
    pane: Callable[[], ToolPane] | None = None
    suggest: Callable[[str], list[Suggestion]] | None = None
