"""OSINT tool: find where a username exists, and keep profiles of what you confirm."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.osint.cli import app

    return app


def _pane():
    from athena.tools.osint.pane import OsintPane

    return OsintPane()


TOOL = Tool(
    name="osint",
    title="OSINT",
    description="Look up usernames and real names, and keep people profiles.",
    cli=_cli,
    pane=_pane,
)
