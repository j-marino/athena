"""Games tool: learn git and more by fixing real problems with the real programs, in a sandbox."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.games.cli import app

    return app


TOOL = Tool(
    name="games",
    title="Games",
    description="Learn by fixing real problems with real commands, in a sandbox.",
    cli=_cli,
)
