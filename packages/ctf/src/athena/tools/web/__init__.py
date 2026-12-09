"""Web tool: find the clues in web challenges, only on hosts you're allowed to test."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.web.cli import app

    return app


def _pane():
    from athena.tools.web.pane import WebPane

    return WebPane()


def _suggest(text):
    from athena.tools.web.suggest import suggest

    return suggest(text)


TOOL = Tool(
    name="web",
    title="Web challenges",
    description="Look at web challenges for hidden clues and unlinked pages, in scope only.",
    cli=_cli,
    pane=_pane,
    suggest=_suggest,
)
