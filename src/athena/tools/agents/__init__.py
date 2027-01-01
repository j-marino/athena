"""The task board agents share. The commands are `athena agent task`, in `core/agent_cli.py`."""

from athena.core.tool import Tool


def _pane():
    from athena.tools.agents.pane import AgentsPane

    return AgentsPane()


TOOL = Tool(
    name="agents",
    title="Agent tasks",
    description="A task board for AI agents working together on a project.",
    pane=_pane,
)
