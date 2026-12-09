"""Proves a level works: doing nothing fails, each solution solves it, and reset really resets.

The tests and `athena games verify` share this code, so a level can't pass one and fail the other.
"""

from pathlib import Path

from athena.core import flag_notes
from athena.tools.games import lab, levels, netlab
from athena.tools.games.levels import Level

MIN_HINTS = 3
MIN_SOLUTIONS = 1
# Git's own words that aren't flags to explain, like -- on its own.
NO_NOTE_NEEDED = {"--", "-"}


def problems(level: Level, root: Path) -> list[str]:
    """Everything wrong with a level, in plain words. An empty list means it's good.

    It raises netlab.LabUnavailable if this system can't run the level, which says nothing about
    whether the level is any good.
    """
    found: list[str] = []
    missing = levels.missing_programs(level)
    if missing:
        return [f"It needs {', '.join(missing)}, which this system doesn't have."]
    if level.backend == "netlab" and not netlab.available():
        return ["It needs a user namespace inside the sandbox, which this system doesn't allow."]
    if len(level.hints) < MIN_HINTS:
        found.append(f"It has {len(level.hints)} hints, and needs at least {MIN_HINTS}.")
    if len(level.solutions) < MIN_SOLUTIONS:
        found.append("It has no solution to prove it can be solved.")
    if not level.what_changed or not level.bites:
        found.append("It needs explain.what_changed and explain.bites.")
    try:
        found += _play_through(level, root)
    except netlab.LabUnavailable:
        raise
    except (lab.LabError, netlab.NetlabError) as exc:
        found.append(str(exc))
    finally:
        lab.forget(level, root)
    return found


def _play_through(level: Level, root: Path) -> list[str]:
    found: list[str] = []
    with lab.attempt(level, root) as fresh:
        if fresh.solved():
            found.append("It's already solved before anything is done.")
    for number, solution in enumerate(level.solutions, 1):
        with lab.attempt(level, root) as fresh:
            done = fresh.run(solution["run"])
            if done.exit_code != 0:
                found.append(f"Solution {number} failed to run: {done.output[-300:]}")
            elif not fresh.solved():
                still = [check["type"] for check in fresh.failing()]
                found.append(f"Solution {number} doesn't solve it. Still failing: {still}")
    for number, wrong in enumerate(level.not_solutions, 1):
        with lab.attempt(level, root) as fresh:
            fresh.run(wrong["run"])
            if fresh.solved():
                found.append(f"Wrong answer {number} passes, and it shouldn't.")
            expected = wrong.get("expect_says", "")
            if expected and expected not in fresh.near_miss():
                found.append(f"Wrong answer {number} should say: {expected}")
    if level.solutions:
        with lab.attempt(level, root) as fresh:
            fresh.run(level.solutions[0]["run"])
        with lab.attempt(level, root) as fresh:
            if fresh.solved():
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
                    if not name.startswith("-") or name in known | NO_NOTE_NEEDED:
                        continue
                    # -czf is explained if each of its letters is, for programs that allow that.
                    letters = {f"-{letter}" for letter in name[1:]}
                    if name.startswith("--") or not letters <= known:
                        missing.add(f"{stage[0]} {name}")
    return missing
