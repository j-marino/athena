"""Ask tool: plain-English questions, matched to written answers. There's no AI in it."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.ask.cli import app

    return app


def _pane():
    from athena.tools.ask.pane import AskPane

    return AskPane()


TOOL = Tool(
    name="ask",
    title="Ask a question",
    description="Ask a question in plain English. It's matched to written answers, without AI.",
    cli=_cli,
    pane=_pane,
)
