"""Screen tool: capture the screen or a region, then read QR codes and text."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.screen.cli import app

    return app


def _pane():
    from athena.tools.screen.pane import ScreenPane

    return ScreenPane()


TOOL = Tool(
    name="screen",
    title="Screen text & QR",
    description="Capture the screen or a region, then read QR codes and text.",
    cli=_cli,
    pane=_pane,
)
