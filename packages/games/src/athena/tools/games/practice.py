"""What other parts of Athena can ask about levels, to suggest one."""

from athena.tools.games import levels, progress


def level_title(level_id: str) -> str:
    level = levels.get(level_id)
    return level.title if level else ""


def is_solved(level_id: str) -> bool:
    return progress.is_solved(level_id)
