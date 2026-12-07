"""Recipes tool: manage and run the bash recipes behind each section, from the command line."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.recipes.cli import app

    return app


TOOL = Tool(
    name="recipes",
    title="Recipes",
    description="List, add, turn on or off, and run recipes, and see what they ran.",
    cli=_cli,
)
