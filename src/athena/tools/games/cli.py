"""Command-line interface for games."""

import shutil
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.contract import EXIT_FAILED, EXIT_MISSING_CAPABILITY
from athena.core import sandbox
from athena.core.sanitize import sanitize
from athena.tools.games import lab, levels, progress, verify
from athena.tools.games.levels import Level, LevelError

EXAMPLES = """\
Examples:
athena games                       the levels, and what's next
athena games play git              start or carry on with the next git level
athena games play git/wrong-branch play one level
athena games solution ID           see a solution, if you want to

Inside a level you use the real programs, on a throwaway copy, in a sandbox with no network and
none of your files. Type 'game hint' for help, and 'exit' to leave. Your work stays until you
reset."""
app = typer.Typer(invoke_without_command=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
IdArgument = Annotated[str, typer.Argument(metavar="ID", help="A level, like git/wrong-branch.")]


@app.callback()
def main(ctx: typer.Context) -> None:
    """Learn by fixing real problems with real commands, in a sandbox."""
    if ctx.invoked_subcommand is None:
        list_levels(None)


def _fail(message: str, code: int = EXIT_FAILED) -> None:
    err_console.print(Text(message, style="red"))
    raise typer.Exit(code)


def _find(level_id: str) -> Level:
    level = levels.get(level_id)
    if level is None:
        _fail(f"There's no level called {sanitize(level_id)}. 'athena games list' shows them.")
    return level


def _missing(level: Level) -> list[str]:
    return [name for name in level.needs if shutil.which(name) is None]


@app.command("list")
def list_levels(
    subject: Annotated[str | None, typer.Argument(help="Only this subject, like git.")] = None,
) -> None:
    """List the levels, and which you've solved."""
    done = progress.load()
    shown = [item for item in levels.all_levels() if subject in (None, item.subject)]
    if not shown:
        _fail(f"There are no levels for {sanitize(subject or '')}.")
    current = ""
    for level in shown:
        if level.subject != current:
            current = level.subject
            group = [item for item in shown if item.subject == current]
            solved = sum(item.id in done for item in group)
            console.print(Text(f"{current}  {solved} of {len(group)}", style="bold"))
        mark = "x" if level.id in done else " "
        needs = _missing(level)
        extra = f"  (needs {', '.join(needs)})" if needs else ""
        console.print(Text(f" [{mark}] {level.id}  {level.title}{extra}"), soft_wrap=True)
    console.print()
    console.print(Text("Start with: athena games play git", style="dim"))


@app.command()
def play(
    target: Annotated[
        str, typer.Argument(metavar="ID", help="A level, or a subject for its next unsolved level.")
    ],
) -> None:
    """Play a level in this terminal. Your work stays until you reset it."""
    from athena.tools.games.play import play as run_level

    level = _next_unsolved(target) if "/" not in target else _find(target)
    if not sandbox.available():
        _fail(
            "Levels run in a sandbox, and bubblewrap isn't installed, so this can't start. "
            "Install it with: sudo dnf install bubblewrap",
            EXIT_MISSING_CAPABILITY,
        )
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        _fail("A level needs a real terminal to play in.")
    while level is not None:
        needs = _missing(level)
        if needs:
            _fail(f"This level needs {', '.join(needs)}.", EXIT_MISSING_CAPABILITY)
        console.print(Text(f"\n{level.title}", style="bold"))
        console.print(Text(level.goal))
        console.print(
            Text("Type 'game brief' for more, 'game hint' for help, 'exit' to leave.", style="dim")
        )
        session = run_level(level)
        level = levels.next_after(level) if session.wants_next else None


def _next_unsolved(subject: str) -> Level:
    group = [item for item in levels.all_levels() if item.subject == subject]
    if not group:
        _fail(f"There are no levels for {sanitize(subject)}.")
    done = progress.load()
    following = next((item for item in group if item.id not in done), None)
    if following is None:
        console.print(f"You've solved all of {subject}. Play any level again by its name.")
        raise typer.Exit(0)
    return following


@app.command()
def show(level_id: IdArgument) -> None:
    """Show a level's goal, without starting it."""
    level = _find(level_id)
    console.print(Text(level.title, style="bold"))
    console.print(Text(level.goal))
    if level.brief:
        console.print()
        console.print(Text(level.brief.strip()))


@app.command()
def check(level_id: IdArgument) -> None:
    """Check a level you've started, from outside it."""
    level = _find(level_id)
    if not lab.exists(level):
        _fail("You haven't started this level yet.")
    if lab.solved(level):
        progress.mark_solved(level.id, level.revision, 0)
        console.print(Text("Solved.", style="green"))
        return
    console.print(Text(lab.near_miss(level) or "Not yet."))
    raise typer.Exit(EXIT_FAILED)


@app.command()
def hint(
    level_id: IdArgument,
    step: Annotated[int, typer.Option("--step", help="Which hint, starting at 1.")] = 1,
) -> None:
    """Show one hint for a level."""
    level = _find(level_id)
    if not 1 <= step <= len(level.hints):
        _fail(f"This level has hints 1 to {len(level.hints)}.")
    console.print(Text(f"Hint {step} of {len(level.hints)}: {level.hints[step - 1]}"))


@app.command()
def solution(level_id: IdArgument) -> None:
    """Show a level's solution. Nothing is run."""
    from athena.tools.games.play import solution_text

    console.print(Text(solution_text(_find(level_id))), soft_wrap=True)


@app.command()
def reset(level_id: IdArgument) -> None:
    """Throw away your work on a level, so it starts fresh next time."""
    level = _find(level_id)
    try:
        lab.forget(level)
    except lab.LabError as exc:
        _fail(str(exc))
    console.print("Done. It'll start fresh next time.")


@app.command("verify")
def verify_level(
    path: Annotated[Path, typer.Argument(help="A level's file, to test it.")],
) -> None:
    """For level authors: prove a level works. Its own commands run, in the sandbox."""
    import tempfile

    if not sandbox.available():
        _fail("Checking a level needs bubblewrap.", EXIT_MISSING_CAPABILITY)
    try:
        level = levels.load_file(path)
    except LevelError as exc:
        _fail(str(exc))
    with tempfile.TemporaryDirectory(prefix="athena-verify-") as work:
        found = verify.problems(level, Path(work))
    for problem in found:
        console.print(Text(f"- {sanitize(problem)}", style="yellow"))
    if found:
        raise typer.Exit(EXIT_FAILED)
    console.print(Text(f"{level.id} works.", style="green"))
