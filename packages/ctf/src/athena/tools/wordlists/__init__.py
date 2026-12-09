"""Wordlists tool: download, list and choose wordlists, one folder per kind."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.wordlists.cli import app

    return app


def _pane():
    from athena.tools.wordlists.pane import WordlistsPane

    return WordlistsPane()


TOOL = Tool(
    name="wordlists",
    title="Wordlists",
    description="Download and choose wordlists for passwords, usernames, web paths and fuzzing.",
    cli=_cli,
    pane=_pane,
)
