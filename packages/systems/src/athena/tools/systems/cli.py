"""Command-line interface for systems."""

import sys
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.contract import EXIT_FAILED, EXIT_MISSING_CAPABILITY, EXIT_USAGE
from athena.core import sandbox
from athena.core.sanitize import sanitize
from athena.tools.systems import (
    checking,
    levels,
    progress,
    report,
    session,
    toolchain,
    verify,
    workspace,
)
from athena.tools.systems.levels import Level

EXAMPLES = """\
Examples:
athena systems                     the languages, and what's next
athena systems list rust           the levels, in the order of the book
athena systems play rust           start or carry on with the next level
athena systems picture ID          step through a picture of what memory is doing
athena systems check ID            build your code and run the tests, in a sandbox
athena systems error E0382         what a compiler error means, in plain English

You write real code, in your own editor if you like, and build it with the real compiler. Athena
checks it by what it does, so any correct solution passes. Levels run in a sandbox with no network
and none of your files. Running cargo in your own terminal doesn't use the sandbox.
'athena systems shell ID' gives you a terminal that does."""
app = typer.Typer(invoke_without_command=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
IdArgument = Annotated[str, typer.Argument(metavar="ID", help="A level, like rust/moved-string.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print a report a script can read.")]


@app.callback()
def main(ctx: typer.Context) -> None:
    """Learn systems programming by writing real code, with pictures of what memory is doing."""
    if ctx.invoked_subcommand is None:
        _overview()


def _fail(message: str, code: int = EXIT_FAILED) -> None:
    err_console.print(Text(sanitize(message), style="red"))
    raise typer.Exit(code)


def _say(text: str) -> None:
    session.show(console, text)


def _find(level_id: str, as_json: bool = False, command: str = "") -> Level:
    level = levels.get(level_id)
    if level is None:
        message = f"There's no level called {sanitize(level_id)}. 'athena systems list' shows them."
        if as_json:
            report.show(report.failure(command, message))
            raise typer.Exit(EXIT_FAILED)
        _fail(message)
    return level


def _next_unsolved(subject: str) -> Level | None:
    done = progress.load()
    return next((item for item in levels.in_subject(subject) if item.id not in done), None)


def _overview() -> None:
    done = progress.load()
    for subject in levels.subjects():
        group = levels.in_subject(subject.name)
        solved = sum(level.id in done for level in group)
        _say(f"{subject.name}  {solved} of {len(group)}   {subject.about}")
        if not toolchain.find(subject).found:
            _say("  It isn't installed. 'athena systems needs' says how to get it.")
        following = _next_unsolved(subject.name)
        if following:
            _say(f"  Next: athena systems play {following.id}")
    _say("\n'athena systems list' shows the levels, in the order of the book.")


@app.command("list")
def list_levels(
    subject: Annotated[str | None, typer.Argument(help="A language, like rust.")] = None,
    as_json: JsonOption = False,
) -> None:
    """List the levels, chapter by chapter."""
    names = [item.name for item in levels.subjects()]
    if subject is not None and subject not in names:
        message = f"There's no language called {sanitize(subject)}. There's: {', '.join(names)}"
        if as_json:
            report.show(report.failure("list", message))
            raise typer.Exit(EXIT_FAILED)
        _fail(message)
    shown = levels.in_subject(subject) if subject else levels.all_levels()
    if as_json:
        report.show(report.listing("list", shown))
        return
    done = progress.load()
    for info in levels.subjects():
        if subject and info.name != subject:
            continue
        for chapter in info.chapters:
            group = levels.in_chapter(info.name, chapter.id)
            if not group:
                continue
            solved = sum(level.id in done for level in group)
            _say(f"\n{chapter.title}  ({solved} of {len(group)})")
            for level in group:
                mark = "x" if level.id in done else " "
                pictures = "  [picture]" if level.visuals else ""
                _say(f"  [{mark}] {level.id:<30} {level.title}{pictures}")


@app.command()
def show(level_id: IdArgument, as_json: JsonOption = False) -> None:
    """Show a level: its goal, its story, and where your code is."""
    level = _find(level_id, as_json, f"show {level_id}")
    text = session.describe(level, levels.subject_of(level))
    if as_json:
        report.show(report.level_text(f"show {level_id}", level, text))
        return
    _say(text)


def _pick(target: str | None) -> Level | None:
    if target is None:
        following = next(
            (found for found in map(lambda s: _next_unsolved(s.name), levels.subjects()) if found),
            None,
        )
        if following is None:
            _say("You've solved them all. 'athena systems list' shows them.")
        return following
    if levels.subject_info(target) is not None:
        following = _next_unsolved(target)
        if following is None:
            _say(f"You've solved all of {sanitize(target)}.")
        return following
    return _find(target)


@app.command()
def play(
    target: Annotated[
        str | None,
        typer.Argument(metavar="[ID|LANGUAGE]", help="A level, or the next in a language."),
    ] = None,
) -> None:
    """Sit down at a level: keys for checking, pictures, hints and a sandboxed shell."""
    level = _pick(target)
    if level is None:
        return
    subject = levels.subject_of(level)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        workspace.start(level, subject)
        _say(session.describe(level, subject))
        _say("\nThe menu needs a real terminal. 'athena systems check ID' works from anywhere.")
        return
    session.play(console, level, subject)


@app.command()
def start(level_id: IdArgument) -> None:
    """Make your folder for a level, if it isn't there yet, and say where it is."""
    level = _find(level_id)
    folder = workspace.start(level, levels.subject_of(level))
    _say(f"{folder}/{level.open_file}")


@app.command()
def path(level_id: IdArgument) -> None:
    """Say where your code for a level is, so a script or an editor can open it."""
    level = _find(level_id)
    _say(str(workspace.work_dir(level)))


@app.command()
def check(
    level_id: IdArgument,
    as_json: JsonOption = False,
    watch: Annotated[
        bool, typer.Option("--watch", "-w", help="Check again each time you save.")
    ] = False,
) -> None:
    """Build your code and run the tests in the sandbox, and explain what comes back."""
    level = _find(level_id, as_json, f"check {level_id}")
    subject = levels.subject_of(level)
    if watch and sys.stdin.isatty():
        with session._Keys():
            session.watch(console, level, subject)
        return
    result = checking.check(level, subject)
    session.record(result, level)
    if as_json:
        built = report.check_report(level, result)
        report.show(built)
        raise typer.Exit(built.exit_code)
    _say(result.text())
    if result.cannot_run:
        raise typer.Exit(EXIT_MISSING_CAPABILITY)
    if not result.solved:
        raise typer.Exit(EXIT_FAILED)


@app.command()
def picture(
    level_id: IdArgument,
    show_all: Annotated[
        bool, typer.Option("--all", help="Print every step, one after another.")
    ] = False,
) -> None:
    """Step through a level's pictures of memory, borrows and threads."""
    level = _find(level_id)
    subject = levels.subject_of(level)
    if show_all or not (sys.stdin.isatty() and sys.stdout.isatty()):
        session.print_all_pictures(console, level, subject)
        return
    with session._Keys():
        session.step_through(console, level, subject)


@app.command()
def hint(
    level_id: IdArgument,
    number: Annotated[int, typer.Argument(help="How many hints to show.")] = 1,
    as_json: JsonOption = False,
) -> None:
    """Show a level's hints, from the idea to the exact change."""
    level = _find(level_id, as_json, f"hint {level_id}")
    text = session.hint_text(level, number)
    if as_json:
        report.show(report.level_text(f"hint {level_id}", level, text))
        return
    _say(text)


@app.command()
def solution(level_id: IdArgument, as_json: JsonOption = False) -> None:
    """Show a way to solve a level, if you want to."""
    level = _find(level_id, as_json, f"solution {level_id}")
    text = session.solution_text(level)
    if as_json:
        report.show(report.level_text(f"solution {level_id}", level, text))
        return
    _say(text)


@app.command("explain")
def explain_level(level_id: IdArgument, as_json: JsonOption = False) -> None:
    """Say what a level taught, where it bites, and how it's used in real systems."""
    level = _find(level_id, as_json, f"explain {level_id}")
    text = session.explain_text(level, levels.subject_of(level))
    if as_json:
        report.show(report.level_text(f"explain {level_id}", level, text))
        return
    _say(text)


@app.command()
def error(
    code: Annotated[str, typer.Argument(metavar="CODE", help="A compiler error, like E0382.")],
    as_json: JsonOption = False,
) -> None:
    """Say what a compiler error means, in plain English."""
    wanted = code.upper()
    for subject in levels.subjects():
        known = subject.errors.get(wanted)
        if known:
            link = subject.error_link.format(code=wanted)
            if as_json:
                report.show(report.error_note(f"error {wanted}", wanted, known, link))
                return
            _say(f"{wanted}: {known['title']}\n\n{known['plain']}\n\nWhat to try: {known['try']}")
            _say(f"\nMore: {link}")
            return
    message = (
        f"Athena has no note on {sanitize(code)}. 'rustc --explain {sanitize(wanted)}' may help."
    )
    if as_json:
        report.show(report.failure(f"error {sanitize(code)}", message))
        raise typer.Exit(EXIT_FAILED)
    _fail(message)


@app.command()
def shell(level_id: IdArgument) -> None:
    """Open a shell in the sandbox with the real tools, and check your code when you leave."""
    level = _find(level_id)
    subject = levels.subject_of(level)
    why = checking.why_not(level, subject)
    if why:
        _fail(why, EXIT_MISSING_CAPABILITY)
    if not sys.stdin.isatty():
        _fail("The shell needs a real terminal.", EXIT_USAGE)
    problem = session.open_shell(level, subject)
    if problem:
        _fail(problem)
    session.run_check(console, level, subject)


@app.command()
def needs(as_json: JsonOption = False) -> None:
    """Say whether the compiler is installed, and how to get it if not. Installs nothing."""
    if as_json:
        report.show(report.needs("needs"))
        return
    _say(f"Sandbox (bubblewrap): {'yes' if sandbox.available() else 'no'}")
    if not sandbox.available():
        _say("  To install it: sudo dnf install bubblewrap")
    for subject in levels.subjects():
        chain = toolchain.find(subject)
        _say(f"{subject.title}: {'installed' if chain.found else 'not installed'}")
        for name, step in subject.steps.items():
            lacking = [item for item in step.programs if item not in chain.programs]
            if lacking:
                _say(f"  Missing for {name}: {', '.join(lacking)}")
        if not chain.found or any(
            item not in chain.programs for step in subject.steps.values() for item in step.programs
        ):
            _say("\nAthena doesn't install these itself. To get them, copy one of these:")
            for line in toolchain.how_to_get(subject):
                _say(f"  {line}")
            _say("  With rustup, the extra tools are: rustup component add clippy rustfmt")


@app.command()
def reset(
    level_id: IdArgument,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
) -> None:
    """Delete your code for a level, so it starts fresh. This can't be undone."""
    level = _find(level_id)
    if not workspace.exists(level):
        _say("You haven't started this level, so there's nothing to reset.")
        return
    if not sandbox.available():
        _fail("Resetting needs bubblewrap, which isn't installed.", EXIT_MISSING_CAPABILITY)
    folder = workspace.work_dir(level)
    if not yes and not typer.confirm(f"Delete your code in {folder}?"):
        return
    try:
        workspace.reset(level)
    except workspace.WorkspaceError as exc:
        _fail(str(exc))
    _say("Reset. It starts fresh next time.")


@app.command()
def clean() -> None:
    """Delete Athena's build folders, to free up disk space. Your code stays."""
    removed, stuck = workspace.clean_builds()
    _say(f"Removed {removed} build folder{'' if removed == 1 else 's'}. Your code wasn't touched.")
    if stuck:
        _fail(f"These wouldn't go: {', '.join(stuck)}")


@app.command()
def forget(
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
) -> None:
    """Clear your record of solved levels. Your code stays."""
    done = progress.load()
    if not done:
        _say("Nothing is recorded.")
        return
    if not yes and not typer.confirm(f"Forget {len(done)} solved levels?"):
        return
    progress.forget(list(done))
    _say("Forgotten.")


@app.command("verify")
def verify_levels(
    target: Annotated[
        str | None, typer.Argument(metavar="[ID|LANGUAGE]", help="What to prove. Default: all.")
    ] = None,
    as_json: JsonOption = False,
) -> None:
    """Prove levels work: their start fails, solutions pass and wrong answers fail."""
    if target is None:
        chosen = levels.all_levels()
    elif levels.subject_info(target) is not None:
        chosen = levels.in_subject(target)
    else:
        chosen = [_find(target, as_json, "verify")]
    results: dict[str, list[str]] = {}
    with tempfile.TemporaryDirectory(prefix="athena-verify-") as scratch:
        for level in chosen:
            found = results[level.id] = verify.problems(level, Path(scratch))
            if as_json:
                continue
            _say(f"{'ok ' if not found else 'BAD'} {level.id}")
            for problem in found:
                _say(f"    {problem}")
    if as_json:
        built = report.verified("verify", results)
        report.show(built)
        raise typer.Exit(built.exit_code)
    bad = sum(bool(found) for found in results.values())
    _say(f"\n{len(chosen) - bad} of {len(chosen)} levels proved.")
    if bad:
        raise typer.Exit(EXIT_FAILED)
