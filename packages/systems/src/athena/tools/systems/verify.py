"""Proves a level works: its start fails, each solution passes, and each wrong answer fails.

The tests and `athena systems verify` share this code, so a level can't pass one and fail the other.
It writes only into the folder it's given, never into your own work.
"""

from pathlib import Path

from athena.core import sandbox
from athena.tools.systems import checking, levels, toolchain, visuals, workspace
from athena.tools.systems.levels import Attempt, Level, Subject
from athena.tools.systems.workspace import Place

MIN_HINTS = 3
# A level can't run anything on your system if someone opens it in an editor with a language server.
# These are what would let opening a folder start a program.
_RUNS_AT_BUILD = ("build.rs", ".cargo/config.toml", ".cargo/config")
_NEEDS_NETWORK = ("[dependencies.", "[build-dependencies", "[dev-dependencies")


def _apply(level: Level, place: Place, files) -> None:
    folder = workspace.work_dir(level, place)
    for item in files:
        target = folder / item.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(item.text, encoding="utf-8")


def _attempt(level: Level, subject: Subject, place: Place, attempt: Attempt | None):
    workspace.reset(level, place)
    workspace.start(level, subject, place)
    if attempt is not None:
        _apply(level, place, attempt.files)
    return checking.check(level, subject, place)


def data_problems(level: Level, subject: Subject) -> list[str]:
    """What's wrong with the level's own data. Nothing here runs anything."""
    found: list[str] = []
    if len(level.hints) < MIN_HINTS:
        found.append(f"It has {len(level.hints)} hints, and needs at least {MIN_HINTS}.")
    if not level.solutions:
        found.append("It has no solution to prove it can be solved.")
    if not level.not_solutions:
        found.append("It has no wrong answer to prove the checks can fail.")
    if not level.what_changed or not level.bites:
        found.append("It needs explain.what_changed and explain.bites.")
    if not level.book:
        found.append("It needs a link to the matching part of the book.")
    if subject.chapter(level.chapter) is None:
        found.append(f"Its chapter {level.chapter} isn't in the language's list.")
    if not any(check["type"] != "catches" for check in level.checks):
        found.append("It needs at least one check that runs your code.")
    everything = [
        *level.start,
        *level.hidden,
        *(item for attempt in (*level.solutions, *level.not_solutions) for item in attempt.files),
    ]
    for item in everything:
        if item.path in _RUNS_AT_BUILD:
            found.append(f"It has {item.path}, which would run or configure things at build time.")
        if item.path == "Cargo.toml" and _has_dependencies(item.text):
            found.append("Its Cargo.toml has dependencies, and there's no network in the sandbox.")
    for visual in level.visuals:
        found += visuals.problems(visual)
    return found


def _has_dependencies(manifest: str) -> bool:
    lines = [line.strip() for line in manifest.splitlines()]
    if any(line.startswith(_NEEDS_NETWORK) for line in lines):
        return True
    in_section = False
    for line in lines:
        if line.startswith("["):
            in_section = line == "[dependencies]"
        elif in_section and line and not line.startswith("#"):
            return True
    return False


def problems(level: Level, root: Path) -> list[str]:
    """Everything wrong with a level, in plain words. An empty list means it's good."""
    subject = levels.subject_of(level)
    found = data_problems(level, subject)
    if not sandbox.available():
        return [*found, "It can't be proved here: bubblewrap isn't available."]
    missing = toolchain.missing_for(level, subject)
    if missing:
        return [*found, f"It needs {', '.join(missing)}, which this system doesn't have."]
    place = workspace.temporary_place(root)
    try:
        found += _play_through(level, subject, place)
    except workspace.WorkspaceError as exc:
        found.append(str(exc))
    finally:
        workspace.reset(level, place)
    return found


def _play_through(level: Level, subject: Subject, place: Place) -> list[str]:
    found: list[str] = []
    result = _attempt(level, subject, place, None)
    if result.cannot_run:
        return [result.cannot_run]
    if result.solved:
        found.append("It's already solved before anything is done.")
    if level.start_error and level.start_error not in result.error_codes:
        found.append(
            f"It should start with the compiler error {level.start_error}, "
            f"and gave {result.error_codes or 'none'}."
        )
    for number, solution in enumerate(level.solutions, 1):
        result = _attempt(level, subject, place, solution)
        if not result.solved:
            found.append(f"Solution {number} doesn't solve it:\n{result.text()[:1800]}")
    for number, wrong in enumerate(level.not_solutions, 1):
        result = _attempt(level, subject, place, wrong)
        if result.solved:
            found.append(f"Wrong answer {number} passes, and it shouldn't.")
        if wrong.expect_says and wrong.expect_says not in result.text():
            found.append(f"Wrong answer {number} should say: {wrong.expect_says}\n{result.text()}")
        if wrong.expect_error and wrong.expect_error not in result.error_codes:
            found.append(
                f"Wrong answer {number} should give {wrong.expect_error}, "
                f"and gave {result.error_codes or 'none'}."
            )
    # A reset has to bring back the unsolved start, however it was solved.
    if level.solutions:
        _attempt(level, subject, place, level.solutions[0])
        if _attempt(level, subject, place, None).solved:
            found.append("It's still solved after a reset.")
    for visual in level.visuals:
        if visual.kind == "trace":
            steps, why = checking.trace_steps(level, subject, visual, place)
            if why:
                found.append(f"The picture '{visual.title}' failed: {why}")
            found += visuals.problems(visual, steps)
    return found
