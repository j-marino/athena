"""Indicators tool: recognise URLs, IPs, domains and CVE IDs, and clean them up."""

from athena.core.tool import Tool


def _cli():
    from athena.tools.indicators.cli import app

    return app


def _pane():
    from athena.tools.indicators.detect import suggest
    from athena.tui.suggestions import TextAnalysisPane

    return TextAnalysisPane(
        suggest,
        "Finds links, IPs, domains and CVE numbers in text, and offers to clean or look them up.",
    )


def _suggest(text):
    from athena.tools.indicators.detect import suggest

    return suggest(text)


TOOL = Tool(
    name="indicators",
    title="Links, IPs & CVEs",
    description="Find links, IPs, domains and CVE numbers in text, and clean them up.",
    cli=_cli,
    pane=_pane,
    suggest=_suggest,
)
