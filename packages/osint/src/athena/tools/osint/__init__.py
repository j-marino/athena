"""OSINT tool: find where a username exists, and keep profiles of what you confirm."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.osint.cli import app

    return app


def _pane():
    from athena.tools.osint.pane import OsintPane

    return OsintPane()


def _suggest(text):
    from athena.tools.osint.suggest import suggest

    return suggest(text)


TOOL = Tool(
    name="osint",
    title="Username search",
    description="Look up usernames and real names, and keep people profiles.",
    cli=_cli,
    pane=_pane,
    suggest=_suggest,
)
