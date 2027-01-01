"""What agent output saved, measured. The command is `athena agent stats`."""

from athena.core.tool import Tool


def _pane():
    from athena.tools.tokens.pane import TokensPane

    return TokensPane()


TOOL = Tool(
    name="tokens",
    title="Tokens saved",
    description="How many tokens short agent output has saved.",
    pane=_pane,
)
