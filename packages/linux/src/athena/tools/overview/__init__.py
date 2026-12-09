"""Overview tool: what this machine is, who can get in, and what's worth improving."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.overview.cli import app

    return app


def _pane():
    from athena.tools.overview.pane import OverviewPane

    return OverviewPane()


TOOL = Tool(
    name="overview",
    title="Machine overview",
    description="See what this machine is, who can get in, and what's worth improving.",
    cli=_cli,
    pane=_pane,
)
