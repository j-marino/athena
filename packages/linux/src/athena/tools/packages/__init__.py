"""Packages tool: updates, leftovers and broken dependencies. It changes nothing."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.packages.cli import app

    return app


TOOL = Tool(
    name="packages",
    title="Package health",
    description="See updates, leftovers and broken packages. It changes nothing.",
    cli=_cli,
)
