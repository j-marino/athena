"""Systems tool: learn systems programming by writing real code, checked by what it does."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.systems.cli import app

    return app


def _pane():
    from athena.tools.systems.pane import SystemsPane

    return SystemsPane()


TOOL = Tool(
    name="systems",
    title="Rust practice",
    description="Learn systems programming by writing real code, with pictures of memory.",
    cli=_cli,
    pane=_pane,
)
