"""The options every report command shares for AI agents, and what they do.

Kept apart from `agent_output`, which the fast launcher loads without Typer.
"""

import sys
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated

import typer

from athena.contract import Report
from athena.core import agent_output


class Format(StrEnum):
    text = "text"
    json = "json"
    agent = "agent"


class Detail(StrEnum):
    brief = "brief"
    normal = "normal"
    full = "full"


FormatOption = Annotated[
    Format | None,
    typer.Option("--format", help="text, json, or agent: short lines for an AI agent."),
]
DetailOption = Annotated[
    Detail, typer.Option("--detail", help="With --format agent, how much to say.")
]
MaxBytesOption = Annotated[
    int | None,
    typer.Option("--max-bytes", min=200, help="With --format agent, the most it may print."),
]
FindingOption = Annotated[
    str | None,
    typer.Option("--finding", help="With --format agent, everything about one finding ID."),
]

# The option names that may be logged. Anything else on the command line is left out.
_LOGGED = {
    "--brief",
    "--deep",
    "--detail",
    "--details",
    "--finding",
    "--format",
    "--from-snapshot",
    "--json",
    "--max-bytes",
    "--no-recipes",
    "--recursive",
    "--save",
    "--save-snapshot",
    "--stable",
    "--window",
}


def flags() -> list[str]:
    return [name for name in (a.split("=", 1)[0] for a in sys.argv[1:]) if name in _LOGGED]


@dataclass(frozen=True)
class AgentOptions:
    fmt: str | None = None
    detail: str = "normal"
    max_bytes: int | None = None
    finding: str | None = None

    def format(self, as_json: bool = False) -> str:
        return agent_output.resolve_format(self.fmt, as_json)

    def emit(self, report: Report) -> None:
        """Print the report as agent lines."""
        text = agent_output.emit_report(
            report,
            fmt="agent",
            detail=str(self.detail),
            max_bytes=self.max_bytes,
            finding_id=self.finding,
            flags=flags(),
        )
        sys.stdout.write(text)
