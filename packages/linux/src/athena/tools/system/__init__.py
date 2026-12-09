"""System tool: reads how this Linux machine is doing, and explains it. It changes nothing."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.system.cli import app

    return app


def _pane():
    from athena.tools.system.pane import SystemPane

    return SystemPane()


TOOL = Tool(
    name="system",
    title="Boot time",
    description="See how this Linux machine is doing, and learn why. It changes nothing.",
    cli=_cli,
    pane=_pane,
)
