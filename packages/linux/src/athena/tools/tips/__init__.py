"""Tips tool: where your own commands could be shorter. Off unless you turn it on."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.tips.cli import app

    return app


TOOL = Tool(
    name="tips",
    title="Shell tips",
    description="See where your own commands could be shorter. Off unless you turn it on.",
    cli=_cli,
)
