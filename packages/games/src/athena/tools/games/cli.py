"""Command-line interface for games."""

import os
import sys
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.contract import EXIT_FAILED, EXIT_MISSING_CAPABILITY, EXIT_USAGE, Check
from athena.core import sandbox, settings
from athena.core.sanitize import sanitize
from athena.tools.games import downloads, lab, levels, netlab, progress, report, verify
from athena.tools.games.levels import Level, LevelError

EXAMPLES = """\
Examples:
athena games                       the subjects, and what's next
athena games list git              the levels in a subject
athena games play git              start or carry on with the next git level
athena games play git/wrong-branch play one level
athena games solution ID           see a solution, if you want to

Inside a level you use the real programs, on a throwaway copy, in a sandbox with no network and
none of your files. Type 'game hint' for help, and 'exit' to leave. Your work stays until you
reset, or until you solve it."""
app = typer.Typer(invoke_without_command=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
IdArgument = Annotated[str, typer.Argument(metavar="ID", help="A level, like git/wrong-branch.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print a report a script can read.")]
NO_SANDBOX = (
    "Levels run in a sandbox, and bubblewrap isn't installed, so this can't start. "
    "Install it with your package manager, for example: sudo dnf install bubblewrap"
)
NEW_LEVEL = '''\
format = 1
id = "{level_id}"
revision = 1
title = "Say what this level teaches"
order = 100
needs = []
teaches = ["printf"]
goal = "One line saying how things should end up. Here: notes.txt should say hello."
brief = """
A longer description of the problem, for people who want one. A level should teach one real thing
that someone meets at work.
"""

# Files are written first. Then the script runs, in the sandbox, in a folder of its own.
[setup]
script = """
echo "not yet" > notes.txt
"""

# All of these must pass. They look at how things ended up, and never at what was typed.
[[checks]]
type = "file.equals"
path = "notes.txt"
text = "hello"

# What to say about a wrong state that you can recognise.
[[feedback]]
when = {{ type = "file.absent", path = "notes.txt" }}
says = "notes.txt has gone. 'game reset' puts it back."

# From the idea, to the tool to look at, to the exact command.
[hints]
steps = [
  "The file needs new contents, and the old ones don't matter.",
  "A > sends a command's output into a file, and replaces what was there.",
  "echo hello > notes.txt",
]

# 'athena games verify' runs each of these to prove the level can be solved.
[[solutions]]
why = "Replace the file's contents."
run = ["echo hello > notes.txt"]

# Wrong ideas, to prove the level doesn't pass them.
[[not_solutions]]
why = "Adding to the file leaves the old line there."
run = ["echo hello >> notes.txt"]

[explain]
what_changed = "notes.txt now has one line. The old contents are gone."
bites = "A > replaces a file without asking, so check the name before you press Enter."
'''


@app.callback()
def main(ctx: typer.Context) -> None:
    """Learn by fixing real problems with real commands, in a sandbox."""
    # Old unsolved attempts go first, so nothing below can trip on them. Failing here stops nothing.
    lab.remove_stale()
    if ctx.invoked_subcommand is None:
        _overview()


def _fail(message: str, code: int = EXIT_FAILED) -> None:
    err_console.print(Text(sanitize(message), style="red"))
    raise typer.Exit(code)


def _finish(as_json: bool, command: str, message: str, code: int = EXIT_FAILED) -> None:
    """Stop with a problem. With --json, stdout is still one valid report."""
    if as_json:
        report.show(report.failure(command, message, code))
        raise typer.Exit(code)
    _fail(message, code)


def _find(level_id: str, as_json: bool = False, command: str = "") -> Level:
    level = levels.get(level_id)
    if level is None:
        _finish(
            as_json,
            command,
            f"There's no level called {sanitize(level_id)}. 'athena games list' shows them.",
        )
    return level


def _say_problems_with_yours() -> None:
    for problem in levels.problems_with_yours():
        err_console.print(Text(f"Skipped one of your levels: {sanitize(problem)}", style="yellow"))


def _overview() -> None:
    done = progress.load()
    _say_problems_with_yours()
    following = None
    for subject in levels.subjects():
        group = levels.in_subject(subject.name)
        solved = sum(level.id in done for level in group)
        label = f"{subject.name}  {solved} of {len(group)}"
        if subject.yours:
            label += "  (yours)"
        console.print(Text(label, style="bold"), end="")
        console.print(Text(f"  {sanitize(subject.about)}"), soft_wrap=True)
        if following is None:
            following = next((level for level in group if level.id not in done), None)
    console.print()
    if following is not None:
        console.print(Text(f"Next: athena games play {following.id}", style="dim"), soft_wrap=True)
    console.print(Text("All the levels in a subject: athena games list SUBJECT", style="dim"))


def _marker(level: Level, done: dict) -> str:
    if level.id in done:
        return "x"
    if lab.exists(level):
        return "~"
    return " "


@app.command("list")
def list_levels(
    subject: Annotated[str | None, typer.Argument(help="Only this subject, like git.")] = None,
    as_json: JsonOption = False,
) -> None:
    """List the levels, and which you've solved. An x means solved, and ~ means started."""
    shown = [item for item in levels.all_levels() if subject in (None, item.subject)]
    if not shown:
        _finish(as_json, "list", f"There are no levels for {sanitize(subject or '')}.")
    if as_json:
        report.show(report.listing("list", shown))
        return
    _say_problems_with_yours()
    done = progress.load()
    current = None
    chapter = None
    skipped: set[str] = set()
    for level in shown:
        if level.subject != current:
            current = level.subject
            chapter = None
            group = [item for item in shown if item.subject == current]
            solved = sum(item.id in done for item in group)
            skipped = levels.skipped_chapters(current, done)
            console.print(Text(f"{current}  {solved} of {len(group)}", style="bold"))
        if level.chapter and level.chapter != chapter:
            chapter = level.chapter
            note = "  (skipped by you)" if chapter in skipped else ""
            console.print(Text(f"  {sanitize(chapter)}{note}", style="dim"))
        needs = levels.missing_programs(level)
        extra = f"  (needs {', '.join(needs)})" if needs else ""
        yours = "  (yours)" if level.yours else ""
        line = f" [{_marker(level, done)}] {level.id}  {sanitize(level.title)}{extra}{yours}"
        console.print(Text(line), soft_wrap=True)
    console.print()
    first = subject or next(iter(item.name for item in levels.subjects()), "git")
    console.print(Text(f"Start with: athena games play {first}", style="dim"))


@app.command()
def play(
    target: Annotated[
        str, typer.Argument(metavar="ID", help="A level, or a subject for its next unsolved level.")
    ],
    keep: Annotated[
        bool, typer.Option("--keep", help="Keep your work on a level after solving it.")
    ] = False,
) -> None:
    """Play a level in this terminal. Your work stays until you reset it or solve it."""
    from athena.tools.games.play import play_levels

    level = _next_unsolved(target) if "/" not in target else _find(target)
    why = lab.why_not(level)
    if why:
        _fail(why, EXIT_MISSING_CAPABILITY)
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        _fail("A level needs a real terminal to play in.")
    try:
        play_levels(level, keep=keep)
    except (lab.LabError, netlab.NetlabError) as exc:
        _fail(str(exc))


def _next_unsolved(subject: str) -> Level:
    group = levels.in_subject(subject)
    if not group:
        _fail(f"There are no levels for {sanitize(subject)}.")
    done = progress.load()
    following = next((item for item in group if item.id not in done), None)
    if following is None:
        console.print(
            Text(f"You've solved all of {subject}. Play any level again by its name."),
        )
        raise typer.Exit(0)
    return following


@app.command()
def show(level_id: IdArgument, as_json: JsonOption = False) -> None:
    """Show a level's goal, without starting it."""
    level = _find(level_id, as_json, "show")
    if as_json:
        report.show(report.listing("show", [level]))
        return
    console.print(Text(sanitize(level.title), style="bold"))
    console.print(Text(sanitize(level.goal)))
    if level.brief:
        console.print()
        console.print(Text(sanitize(level.brief.strip())))
    missing = levels.missing_programs(level)
    if missing:
        console.print()
        console.print(Text(f"It needs {', '.join(missing)}.", style="yellow"))


def _need_sandbox(as_json: bool, command: str) -> None:
    if not sandbox.available():
        _finish(as_json, command, NO_SANDBOX, EXIT_MISSING_CAPABILITY)


@app.command()
def check(level_id: IdArgument, as_json: JsonOption = False) -> None:
    """Check a level you've started, from outside it."""
    level = _find(level_id, as_json, "check")
    if level.backend == "read":
        _finish(as_json, "check", "A reading level is answered inside it, with athena games play.")
    _need_sandbox(as_json, "check")
    if not lab.exists(level):
        _finish(as_json, "check", "You haven't started this level yet.")
    if level.is_live:
        _finish(
            as_json,
            "check",
            "What this level checks only exists while you're in it. Use 'game check' inside it.",
        )
    failing = lab.failing(level)
    solved = not failing
    if solved:
        progress.mark_solved(level.id, level.revision, 0)
    said = "" if solved else lab.near_miss(level)
    if as_json:
        report.show(_check_report(level, failing, said))
        raise typer.Exit(0 if solved else EXIT_FAILED)
    if solved:
        console.print(Text("Solved.", style="green"))
        return
    console.print(Text(sanitize(said) or "Not yet."))
    if level.wants_answer:
        console.print(Text("This level ends with 'game answer VALUE', inside it.", style="dim"))
    raise typer.Exit(EXIT_FAILED)


def _check_report(level: Level, failing: list[dict], said: str) -> report.Report:
    outcomes = []
    for number, condition in enumerate(level.checks, 1):
        outcome = "failing" if condition in failing else "passing"
        outcomes.append(Check(f"condition-{number}:{condition['type']}", "ran", outcome))
    solved = not failing
    detail = sanitize(said) or ("Solved." if solved else "Not yet.")
    return report.build(
        "check",
        "ok" if solved else "partial",
        checks=tuple(outcomes),
        findings=(report.level_finding(level, detail, solved=solved),),
        exit_code=0 if solved else EXIT_FAILED,
    )


@app.command()
def hint(
    level_id: IdArgument,
    step: Annotated[int, typer.Option("--step", help="Which hint, starting at 1.")] = 1,
    as_json: JsonOption = False,
) -> None:
    """Show one hint for a level."""
    level = _find(level_id, as_json, "hint")
    if not 1 <= step <= len(level.hints):
        _finish(as_json, "hint", f"This level has hints 1 to {len(level.hints)}.", EXIT_USAGE)
    text = f"Hint {step} of {len(level.hints)}: {level.hints[step - 1]}"
    if as_json:
        report.show(report.build("hint", findings=(report.level_finding(level, text),)))
        return
    console.print(Text(sanitize(text)))


@app.command()
def solution(level_id: IdArgument, as_json: JsonOption = False) -> None:
    """Show a level's solution. Nothing is run."""
    from athena.tools.games.play import solution_text

    level = _find(level_id, as_json, "solution")
    text = solution_text(level)
    if as_json:
        report.show(report.build("solution", findings=(report.level_finding(level, text),)))
        return
    console.print(Text(sanitize(text)), soft_wrap=True)


@app.command()
def reset(level_id: IdArgument, as_json: JsonOption = False) -> None:
    """Throw away your work on a level, so it starts fresh next time."""
    level = _find(level_id, as_json, "reset")
    _need_sandbox(as_json, "reset")
    try:
        lab.forget(level)
    except lab.LabError as exc:
        _finish(as_json, "reset", str(exc))
    if as_json:
        report.show(report.build("reset"))
        return
    console.print("Done. It'll start fresh next time.")


def _can_ask() -> bool:
    return sys.stdin.isatty()


@app.command()
def forget(
    subject: Annotated[str | None, typer.Argument(help="Only this subject, like git.")] = None,
    everything: Annotated[bool, typer.Option("--all", help="Every subject.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Don't ask first.")] = False,
    as_json: JsonOption = False,
) -> None:
    """Clear your record of which levels you've solved. Asks first. Your own levels stay."""
    if bool(subject) == everything:
        _finish(as_json, "forget", "Say which: a subject like git, or --all.", EXIT_USAGE)
    known = progress.load()
    chosen = [key for key in known if everything or key.split("/", 1)[0] == subject]
    what = "every subject" if everything else sanitize(subject or "")
    if not chosen:
        message = f"You have no progress in {what}, so there was nothing to clear."
        if as_json:
            report.show(report.build("forget"))
        else:
            console.print(Text(message))
        return
    if not yes:
        if as_json or not _can_ask():
            _finish(as_json, "forget", "This asks first. Add --yes to go ahead.", EXIT_USAGE)
        if not typer.confirm(f"Clear your progress on {len(chosen)} levels in {what}?"):
            console.print("Nothing was changed.")
            return
    progress.forget(chosen)
    if as_json:
        report.show(report.build("forget"))
        return
    console.print(Text(f"Cleared your progress on {len(chosen)} levels in {what}."))


@app.command()
def clean(as_json: JsonOption = False) -> None:
    """Delete your work on every level you haven't finished. Your progress stays."""
    _need_sandbox(as_json, "clean")
    removed, stuck = lab.clean_all()
    if stuck:
        names = ", ".join(sanitize(name) for name in stuck)
        _finish(as_json, "clean", f"These couldn't be removed: {names}")
    if as_json:
        report.show(report.build("clean"))
        return
    console.print(Text(f"Deleted {removed} saved levels."))


@app.command()
def needs(
    subject: Annotated[str | None, typer.Argument(help="Only this subject, like git.")] = None,
    as_json: JsonOption = False,
) -> None:
    """Show which programs are missing, and the command to install them. Nothing is installed."""
    chosen = [item for item in levels.subjects() if subject in (None, item.name)]
    if not chosen:
        _finish(as_json, "needs", f"There's no subject called {sanitize(subject or '')}.")
    if as_json:
        shown = [level for item in chosen for level in levels.in_subject(item.name)]
        checks = tuple(c for c in map(report.needs_check, shown) if c is not None)
        report.show(report.build("needs", checks=checks))
        return
    if not sandbox.available():
        console.print(Text(NO_SANDBOX, style="yellow"))
    elif not netlab.available():
        console.print(Text(lab.NO_NAMESPACES, style="yellow"))
    for item in chosen:
        missing = sorted(
            {
                name
                for level in levels.in_subject(item.name)
                for name in levels.missing_programs(level)
            }
        )
        wanted = _download_for(item.name)
        if wanted and not missing and not downloads.present(wanted):
            size = downloads.total_size(wanted) / 1e6
            console.print(
                Text(f"{item.name}: needs a download of {size:.0f} MB: athena games get {wanted}")
            )
            continue
        if not missing:
            console.print(Text(f"{item.name}: you have everything it needs."))
            continue
        console.print(Text(f"{item.name}: missing {', '.join(missing)}", style="bold"))
        for system, command in item.install.items():
            console.print(Text(f"  {sanitize(system)}: {sanitize(command)}"), soft_wrap=True)
        if item.note:
            console.print(Text(f"  {sanitize(item.note)}"), soft_wrap=True)


@app.command()
def detail(
    choice: Annotated[
        str | None,
        typer.Argument(help="'full' or 'goal'. Leave it out to see the current one."),
    ] = None,
) -> None:
    """How much a level says. 'full' gives explanations. 'goal' gives just the goal and result."""
    from athena.tools.games.play import DETAIL_SETTING, DETAILS
    from athena.tools.games.play import detail as current

    if choice is None:
        console.print(Text(f"Levels are set to: {current()}"))
        return
    if choice not in DETAILS:
        _fail(f"Choose one of: {', '.join(DETAILS)}.", EXIT_USAGE)
    settings.set_value(DETAIL_SETTING, choice)
    console.print(Text(f"Levels are now set to: {choice}"))


def _download_for(subject: str) -> str:
    """Which download a subject's levels need, if any."""
    group = levels.in_subject(subject)
    return next(
        (
            downloads.FOR_BACKEND[lvl.backend]
            for lvl in group
            if lvl.backend in downloads.FOR_BACKEND
        ),
        "",
    )


@app.command()
def get(
    subject: Annotated[str, typer.Argument(help="What to get: docker or kubernetes.")],
    yes: Annotated[bool, typer.Option("--yes", help="Don't ask first.")] = False,
    remove: Annotated[bool, typer.Option("--remove", help="Delete it again.")] = False,
    as_json: JsonOption = False,
) -> None:
    """Download what a subject needs, after showing the size and asking. Checked by SHA-256."""
    if subject not in downloads.SUBJECTS:
        names = ", ".join(sorted(downloads.SUBJECTS))
        _finish(as_json, "get", f"There's nothing to get for {sanitize(subject)}. Try: {names}.", 2)
    if remove:
        downloads.remove(subject)
        if as_json:
            report.show(report.build("get"))
        else:
            console.print(Text(f"Deleted what was downloaded for {subject}."))
        return
    if downloads.present(subject):
        if as_json:
            report.show(report.build("get"))
        else:
            console.print(Text(f"You already have what {subject} needs."))
        return
    if not yes:
        if as_json or not _can_ask():
            _finish(as_json, "get", "This asks first. Add --yes to go ahead.", EXIT_USAGE)
        console.print(Text(downloads.describe(subject)), soft_wrap=True)
        if not typer.confirm("Download it?"):
            console.print("Nothing was downloaded.")
            return
    try:
        downloads.get(subject, None if as_json else _progress)
    except downloads.DownloadError as exc:
        _finish(as_json, "get", str(exc))
    if as_json:
        report.show(report.build("get"))
    else:
        console.print(Text(f"Done. Try: athena games play {subject}"))


def _progress(text: str) -> None:
    console.print(Text(text), soft_wrap=True)


def _level_files(path: Path) -> list[Path]:
    if path.is_dir():
        files = path.rglob("*.toml")
        return sorted(file for file in files if file.name != levels.SUBJECT_FILE)
    return [path]


@app.command("verify")
def verify_level(
    path: Annotated[Path, typer.Argument(help="A level's file or a folder of them, to test.")],
    as_json: JsonOption = False,
) -> None:
    """For level authors: prove levels work. Their own commands run, in the sandbox."""
    _need_sandbox(as_json, "verify")
    found: list[str] = []
    worked: list[str] = []
    for file in _level_files(path):
        try:
            level = levels.load_file(file)
        except LevelError as exc:
            found.append(str(exc))
            continue
        with tempfile.TemporaryDirectory(prefix="athena-verify-") as work:
            try:
                wrong = verify.problems(level, Path(work))
            except netlab.LabUnavailable as exc:
                wrong = [f"It can't be tried on this system: {exc}"]
        found += [f"{level.id}: {problem}" for problem in wrong]
        if not wrong:
            worked.append(level.id)
    if as_json:
        status = "error" if found else "ok"
        code = EXIT_FAILED if found else 0
        errors = tuple(sanitize(problem) for problem in found)
        report.show(report.build("verify", status, errors=errors, exit_code=code))
        raise typer.Exit(code)
    for problem in found:
        console.print(Text(f"- {sanitize(problem)}", style="yellow"), soft_wrap=True)
    for name in worked:
        console.print(Text(f"{sanitize(name)} works.", style="green"))
    if found:
        raise typer.Exit(EXIT_FAILED)


@app.command()
def new(
    level_id: Annotated[
        str, typer.Argument(metavar="SUBJECT/NAME", help="The new level, like mine/first.")
    ],
) -> None:
    """For level authors: write a starting file to edit. It never replaces one that exists."""
    if not levels.valid_id(level_id):
        _fail(
            "A level's name looks like mine/first, with lowercase letters, numbers and dashes.",
            EXIT_USAGE,
        )
    subject, name = level_id.split("/", 1)
    file = levels.user_dir() / subject / f"{name}.toml"
    file.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        _fail(f"{file} already exists, and Athena won't replace it.")
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write(NEW_LEVEL.format(level_id=level_id))
    console.print(Text(f"Wrote {file}"), soft_wrap=True)
    console.print(Text(f"Edit it, then test it with: athena games verify {file}"), soft_wrap=True)
