"""Proves a level works: doing nothing fails, each solution solves it, and reset really resets.

The tests and `athena games verify` share this code, so a level can't pass one and fail the other.
"""

from pathlib import Path

from athena.core import flag_notes
from athena.tools.games import lab
from athena.tools.games.levels import Level

MIN_HINTS = 3
MIN_SOLUTIONS = 1
# Git's own words that aren't flags to explain, like -- on its own.
NO_NOTE_NEEDED = {"--", "-"}


def problems(level: Level, root: Path) -> list[str]:
    """Everything wrong with a level, in plain words. An empty list means it's good."""
    found: list[str] = []
    if len(level.hints) < MIN_HINTS:
        found.append(f"It has {len(level.hints)} hints, and needs at least {MIN_HINTS}.")
    if len(level.solutions) < MIN_SOLUTIONS:
        found.append("It has no solution to prove it can be solved.")
    if not level.what_changed or not level.bites:
        found.append("It needs explain.what_changed and explain.bites.")
    try:
        found += _play_through(level, root)
    finally:
        lab.forget(level, root)
    return found


def _play_through(level: Level, root: Path) -> list[str]:
    found: list[str] = []
    lab.build(level, root)
    if lab.solved(level, root):
        found.append("It's already solved before anything is done.")
    for number, solution in enumerate(level.solutions, 1):
        lab.clear(level, root)
        lab.build(level, root)
        done = lab.run_commands(level, solution["run"], root)
        if done.exit_code != 0:
            found.append(f"Solution {number} failed to run: {done.output[-300:]}")
        elif not lab.solved(level, root):
            still = [check["type"] for check in lab.failing(level, root)]
            found.append(f"Solution {number} doesn't solve it. Still failing: {still}")
    for number, wrong in enumerate(level.not_solutions, 1):
        lab.clear(level, root)
        lab.build(level, root)
        lab.run_commands(level, wrong["run"], root)
        if lab.solved(level, root):
            found.append(f"Wrong answer {number} passes, and it shouldn't.")
        expected = wrong.get("expect_says", "")
        if expected and expected not in lab.near_miss(level, root):
            found.append(f"Wrong answer {number} should say: {expected}")
    if level.solutions:
        lab.clear(level, root)
        lab.build(level, root)
        lab.run_commands(level, level.solutions[0]["run"], root)
        lab.clear(level, root)
        lab.build(level, root)
        if lab.solved(level, root):
            found.append("It's still solved after a reset.")
    return found


def unexplained_flags(level: Level) -> set[str]:
    """Flags in its solutions with no note, so a level can't quietly skip teaching them."""
    missing: set[str] = set()
    for solution in level.solutions:
        for command in solution["run"]:
            known = {note.flag for note in flag_notes.notes_for(command)}
            for stage in flag_notes._stages(command):
                for word in stage[1:]:
                    name = word.split("=", 1)[0]
                    if name.startswith("-") and name not in known | NO_NOTE_NEEDED:
                        missing.add(f"{stage[0]} {name}")
    return missing
