"""What other parts can ask about a command's flags."""

from athena.core.flag_notes import Note
from athena.domains.shell import commands


def notes_for(command: str) -> list[Note]:
    return [
        Note(stage.program, flag.flag, flag.meaning)
        for stage in commands.explain(command)
        for flag in stage.flags
    ]
