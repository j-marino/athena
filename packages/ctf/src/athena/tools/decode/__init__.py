"""Decode tool: decode base64, hex, URL encoding and JWTs, and identify hashes."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.decode.cli import app

    return app


def _pane():
    from athena.tools.decode.detect import suggest
    from athena.tui.suggestions import TextAnalysisPane

    return TextAnalysisPane(
        suggest, "Decodes base64, hex, URL encoding and JWTs, and identifies hashes."
    )


def _suggest(text):
    from athena.tools.decode.detect import suggest

    return suggest(text)


TOOL = Tool(
    name="decode",
    title="Decode text",
    description="Decode base64, hex, URL encoding and JWTs, and identify hashes.",
    cli=_cli,
    pane=_pane,
    suggest=_suggest,
)
