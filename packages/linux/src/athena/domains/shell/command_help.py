"""What other parts can ask about a command's flags."""

from dataclasses import dataclass

from athena.core.flag_notes import Note
from athena.domains.shell import commands


@dataclass(frozen=True)
class Explained:
    program: str
    flag: str
    meaning: str  # Empty when Athena doesn't know it.
    source: str  # notes, manual, or "" when unknown.


def notes_for(command: str) -> list[Note]:
    return [
        Note(stage.program, flag.flag, flag.meaning)
        for stage in commands.explain(command)
        for flag in stage.flags
    ]


def explain_all(command: str) -> list[Explained]:
    """Every flag in the command, known or not, and where each meaning came from.

    This reads manual pages, so it's for when a person asks for more, like e1 in athena assist.
    """
    found = []
    for stage in commands.explain(command):
        found += [Explained(stage.program, f.flag, f.meaning, f.source) for f in stage.flags]
        found += [Explained(stage.program, flag, "", "") for flag in stage.unknown]
    return found
