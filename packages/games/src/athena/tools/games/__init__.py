"""Games tool: learn git and more by fixing real problems with the real programs, in a sandbox."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.games.cli import app

    return app


def _pane():
    from athena.tools.games.pane import GamesPane

    return GamesPane()


TOOL = Tool(
    name="games",
    title="Practice games",
    description="Learn by fixing real problems with real commands, in a sandbox.",
    cli=_cli,
    pane=_pane,
)
