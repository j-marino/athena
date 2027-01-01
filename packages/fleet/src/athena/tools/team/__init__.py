"""Team tool: one task board for several people and their agents, kept on a machine of yours."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.team.cli import app

    return app


TOOL = Tool(
    name="team",
    title="Team",
    description="One task board for several people and their agents, kept on a machine of yours.",
    cli=_cli,
)
