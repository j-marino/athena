"""Recon tool: what's plugged in, what this machine talks to, and what's around you."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.recon.cli import app

    return app


def _pane():
    from athena.tools.recon.pane import ReconPane

    return ReconPane()


TOOL = Tool(
    name="recon",
    title="Recon dashboard",
    description="What's plugged in, what this machine talks to, and what's around you.",
    cli=_cli,
    pane=_pane,
)
