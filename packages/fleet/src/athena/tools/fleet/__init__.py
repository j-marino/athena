"""Fleet tool: your own machines on your tailnet, and how each is doing."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.fleet.cli import app

    return app


def _pane():
    from athena.tools.fleet.pane import FleetPane

    return FleetPane()


TOOL = Tool(
    name="fleet",
    title="Your machines",
    description="Your own machines on your tailnet: which are up, and how each is doing.",
    cli=_cli,
    pane=_pane,
)
