"""Cmd tool: explain a command and warn about risky ones, without ever running it."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.cmd.cli import app

    return app


TOOL = Tool(
    name="cmd",
    title="Explain a command",
    description="Explain a command and warn about risky ones, without running it.",
    cli=_cli,
)
