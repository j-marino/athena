"""The skill stays short, and every command in it exists."""

import re
import shlex
from pathlib import Path

from athena.core import agent_cli, board

SKILL = Path(__file__).parents[1] / "skills" / "athena" / "SKILL.md"


def test_the_skill_is_short_and_its_board_commands_work():
    text = SKILL.read_text(encoding="utf-8")
    assert len(text.encode()) < 3200
    found = re.findall(r"athena agent (task [^`\n]+)", text)
    assert len(found) >= 5
    for command in found:
        options = agent_cli._parser().parse_args(shlex.split(command))
        assert options.action in board.ACTIONS
