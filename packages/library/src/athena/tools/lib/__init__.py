"""Lib tool: the Agent Library, notes kept across sessions and checked by a person."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.lib.cli import app

    return app


def _pane():
    from athena.tools.lib.pane import LibraryPane

    return LibraryPane()


TOOL = Tool(
    name="lib",
    title="Agent memory",
    description="Notes your agents keep: what worked, what didn't, and what you've checked.",
    cli=_cli,
    pane=_pane,
)
