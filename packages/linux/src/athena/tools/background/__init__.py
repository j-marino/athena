"""Background tool: an optional small job that warns about changes and keeps boot history."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.background.cli import app

    return app


TOOL = Tool(
    name="background",
    title="Hourly checks",
    description="An optional small job that warns about changes and keeps boot history.",
    cli=_cli,
)
