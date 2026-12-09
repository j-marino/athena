"""Putting findings in a useful order. A part can supply a better one for its own kind of findings.

This is the plain version, used when no part supplies one. It treats clues as what to look at first.
"""

from dataclasses import dataclass

from athena.core import parts
from athena.core.findings import Finding

TITLE = "Next steps"
HINT_PREFIX = "The description hints"
MAX_STEPS = 5


@dataclass(frozen=True)
class Plan:
    """What a scan comes down to, most useful first, for the TUI's guide and the command line."""

    flags: list[Finding]  # Most likely first: those in the challenge's stated format lead.
    examples: list[Finding]  # Flag-shaped placeholders, like CTF{...}, from docs or source code.
    steps: list[Finding]
    flag_format: str = ""  # Like TRIAL, when the challenge states one.
    format_source: str = ""


def plan(findings: list[Finding]) -> Plan:
    clues = [f for f in findings if f.kind == "clue"]
    return Plan([], [], clues[:MAX_STEPS])


def build(findings: list[Finding]) -> Finding | None:
    return None


def family(title: str) -> str:
    return title.split(":", 1)[0]


def route(flag: Finding, findings: list[Finding]) -> str:
    return ""


def current():
    """The installed part's ranking, or this plain one."""
    return parts.provider("ranking") or __import__(__name__, fromlist=["plan"])
