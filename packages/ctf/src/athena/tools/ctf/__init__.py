"""CTF tool: analyse challenge files, without ever running or extracting them."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.ctf.cli import app

    return app


def _pane():
    from athena.tools.ctf.pane import CtfPane

    return CtfPane()


def _suggest(text):
    from athena.tools.ctf.suggest import suggest

    return suggest(text)


TOOL = Tool(
    name="ctf",
    title="Analyze challenge",
    description="Analyse challenge files for flags, clues and what to try next.",
    cli=_cli,
    pane=_pane,
    suggest=_suggest,
)
