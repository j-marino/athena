"""The contract between a tool and the rest of Athena."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import typer

    from athena.tui.pane import ToolPane


@dataclass(frozen=True)
class Tool:
    """Describes a tool. Each tool package exposes one of these as `TOOL`.

    `cli` and `pane` are factories, so a tool's heavier imports only happen when they're needed.
    A tool can provide either or both.
    """

    name: str  # Must match the tool's folder name. Also its CLI command.
    title: str  # Shown in the TUI sidebar.
    description: str  # Shown in CLI help.
    cli: Callable[[], typer.Typer] | None = None
    pane: Callable[[], ToolPane] | None = None
