"""Steg tool: look for hidden data in images, audio and video, by reading them only."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.steg.cli import app

    return app


def _pane():
    from athena.tools.steg.pane import StegPane

    return StegPane()


def _suggest(text):
    from athena.tools.steg.suggest import suggest

    return suggest(text)


TOOL = Tool(
    name="steg",
    title="Hidden data (steg)",
    description="Look for hidden data in images, audio and video.",
    cli=_cli,
    pane=_pane,
    suggest=_suggest,
)
