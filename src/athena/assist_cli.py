"""`athena assist`: suggestions for what you're doing in your other terminals, on the command line.

Run it in a spare terminal or split pane. It prints ideas for each command you run elsewhere.
"""

import json
import os
import select
import sys
import threading
import time
from datetime import datetime
from typing import Annotated

import typer
from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from athena.contract import data_envelope
from athena.core import cli_assist, flag_notes, parts, terminal
from athena.core.agent_options import JsonOption
from athena.core.findings import Finding
from athena.core.registry import Discovery
from athena.core.report import print_findings
from athena.core.sanitize import sanitize
from athena.core.suggestion import COPY, Suggestion

console = Console()
err_console = Console(stderr=True)
POLL_SECONDS = 0.3
MAX_SCRIPT_LINES = 6
ShellArgument = Annotated[
    str | None, typer.Argument(help="zsh, bash or fish. Default: your login shell.")
]


def _default_shell() -> str:
    name = os.path.basename(os.environ.get("SHELL", "bash"))
    return name if name in terminal.SHELLS else "bash"


def _fail(message: str) -> None:
    err_console.print(Text(f"Error: {message}", style="red"))
    raise typer.Exit(1)


def build(discovery: Discovery) -> typer.Typer:
    app = typer.Typer(
        no_args_is_help=False,
        epilog=(
            "Examples:\n"
            "athena assist install   add the hook to your shell, once (it asks first)\n"
            "athena assist           ideas for what you run in your other terminals\n"
            "athena assist status    whether the hook is installed and watching\n"
            "athena assist ideas ctf on    CTF ideas, which start off\n\n"
            "Only commands are seen, after you run them, never their output. A command\n"
            "starting with a space is skipped."
        ),
    )

    @app.callback(invoke_without_command=True)
    def watch(
        ctx: typer.Context,
        no_flags: Annotated[
            bool, typer.Option("--no-flags", help="Don't explain the flags in suggested commands.")
        ] = False,
    ) -> None:
        """Suggest commands for what you run in your other terminals. Ctrl+C stops.

        It needs the shell hook: run 'athena assist install' once. Only commands are seen, after
        you run them, never their output. A command starting with a space is skipped.
        """
        if ctx.invoked_subcommand is not None:
            return
        if not terminal.installed_shells():
            err_console.print(
                Text("The shell hook isn't installed yet. Run: athena assist install", "yellow")
            )
        session = cli_assist.Session()
        interactive = sys.stdin.isatty()
        latest: list[Suggestion] = []
        # Each flag is explained once per run, so the same notes don't pile up.
        explained = set() if flag_notes.enabled() and not no_flags else None
        try:
            with terminal.Watcher() as watcher:
                console.print(
                    Text(
                        "Watching the commands you run in your terminals. Nothing runs unless "
                        "you choose it. Ctrl+C stops.",
                        style="dim",
                    )
                )
                if interactive:
                    console.print(
                        Text("Type e and a number, like e1, to see what every flag means.", "dim")
                    )
                while True:
                    for command in watcher.read():
                        latest = _suggestions(discovery, command, session)
                        tips = cli_assist.folder_hints(command, session)
                        _print(command, latest, interactive, explained, tips)
                    if not interactive:
                        time.sleep(POLL_SECONDS)
                    elif select.select([sys.stdin], [], [], POLL_SECONDS)[0]:
                        line = sys.stdin.readline()
                        if line:
                            _choose(line, latest)
                        else:
                            interactive = False  # The input was closed, so stop reading it.
        except terminal.TerminalError as exc:
            _fail(str(exc))
        except KeyboardInterrupt:
            console.print("Stopped.")

    @app.command()
    def install(
        shell: ShellArgument = None,
        yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
    ) -> None:
        """Add the hook to your shell's startup file, so the assistant can see your commands."""
        shell = shell or _default_shell()
        try:
            terminal.hook(shell)
        except terminal.TerminalError as exc:
            _fail(str(exc))
        rc = terminal.RC_FILES[shell].expanduser()
        console.print(
            f"This adds a few lines to {rc}. While an Athena assistant is running, your {shell} "
            "will send each command you run (not its output) to Athena, on this machine only. "
            "See it first with: athena assist hook " + shell,
            markup=False,
            highlight=False,
        )
        if not yes and not typer.confirm("Install it?"):
            raise typer.Exit(0)
        changed = terminal.install(shell)
        console.print(
            f"Installed in {changed}. Open a new terminal, or run: source {changed}",
            markup=False,
            highlight=False,
        )

    @app.command()
    def uninstall(shell: ShellArgument = None) -> None:
        """Remove the hook from your shell's startup file."""
        shell = shell or _default_shell()
        if shell not in terminal.SHELLS:
            _fail(f"Athena supports {', '.join(terminal.SHELLS)}.")
        changed = terminal.uninstall(shell)
        console.print(
            f"Removed from {changed}. Open a new terminal for it to stop.",
            markup=False,
            highlight=False,
        )

    @app.command()
    def hook(shell: ShellArgument = None) -> None:
        """Print the hook's code, to read it or add it yourself."""
        try:
            typer.echo(terminal.hook(shell or _default_shell()), nl=False)
        except terminal.TerminalError as exc:
            _fail(str(exc))

    @app.command()
    def ideas(
        part: Annotated[
            str | None, typer.Argument(help="A part, like ctf or linux. Leave out to list them.")
        ] = None,
        state: Annotated[str | None, typer.Argument(help="on or off.")] = None,
    ) -> None:
        """Turn one part's ideas on or off. CTF ideas start off, so turn them on for CTFs.

        With nothing after it, it lists each part with ideas and whether they're on. While CTF
        ideas are off, a folder that looks like a challenge gets one tip saying how to turn them
        on. 'ctf-hint off' stops that tip. It changes every assistant, the TUI's too, from the
        next command you run.
        """
        known = cli_assist.idea_parts()
        tips = [f"{name}{cli_assist.HINT_SUFFIX}" for name in cli_assist.hint_parts()]
        if part is None:
            off, quiet = cli_assist.ideas_off(), cli_assist.hints_off()
            for name in known:
                shown = "off" if name in off else "on"
                console.print(f"{name}: {shown}", markup=False, highlight=False)
                if f"{name}{cli_assist.HINT_SUFFIX}" in tips:
                    shown = "off" if name in quiet else "on"
                    console.print(
                        f"{name}{cli_assist.HINT_SUFFIX}: {shown}   (a tip, while {name} ideas "
                        "are off, in folders where they could help)",
                        markup=False,
                        highlight=False,
                    )
            console.print(
                Text("Change one with: athena assist ideas PART on|off", style="dim"),
            )
            return
        if part not in known and part not in tips:
            _fail(
                f"No installed part called {part} has ideas. "
                f"You can change: {', '.join(known + tips)}."
            )
        if state not in ("on", "off"):
            _fail("Say on or off, like: athena assist ideas ctf on")
        if part in tips:
            cli_assist.set_hint(part.removesuffix(cli_assist.HINT_SUFFIX), state == "on")
            console.print(f"The {part} tip is {state}.", markup=False, highlight=False)
            return
        cli_assist.set_ideas(part, state == "on")
        console.print(f"{part} ideas are {state}.", markup=False, highlight=False)

    @app.command()
    def status(as_json: JsonOption = False) -> None:
        """Show whether the hook is installed, and whether an assistant is watching."""
        shells = terminal.installed_shells()
        try:
            watching = (terminal.runtime_dir() / "on").exists()
        except terminal.TerminalError as exc:
            _fail(str(exc))
        if as_json:
            data = {"hook_installed_for": list(shells), "watching": watching}
            typer.echo(json.dumps(data_envelope("assist", "status", data), indent=2))
            return
        console.print(f"Hook installed for: {', '.join(shells) or 'none'}", markup=False)
        console.print(f"An assistant is watching now: {'yes' if watching else 'no'}")

    return app


def _suggestions(
    discovery: Discovery, command: terminal.Command, session: cli_assist.Session
) -> list[Suggestion]:
    found = cli_assist.suggest(command, session)
    for tool in discovery.tools:
        if tool.suggest is None:
            continue
        try:
            found += [item for item in tool.suggest(command.text) if item.action == COPY]
        except Exception:
            continue
    return found


def _print(
    command: terminal.Command,
    suggestions: list[Suggestion],
    can_choose: bool = False,
    explained: set | None = None,
    tips: list[Suggestion] | None = None,
) -> None:
    """One command and its ideas, under a heavy line so each command is easy to find again.

    Tips come last and have no number, so they never take an idea's place or its number.
    """
    console.print()
    console.rule(
        Text(datetime.now().strftime("%H:%M:%S"), style="bold blue"),
        characters="=",
        style="blue",
        align="right",
    )
    line = Text(f"$ {sanitize(command.text)}", style="bold")
    if command.failed:
        line.append(f"   exit {command.exit_code}", style="bold red")
    console.print(line)
    if not suggestions:
        console.print(Text("  No new ideas.", style="dim"))
    for number, item in enumerate(suggestions, 1):
        if number > 1:
            console.rule(style="dim", characters="-")
        title = Text(f"  {number}. ", style="bold cyan")
        title.append(sanitize(item.title))
        if item.runs:
            title.append("  [can run]", style="green")
        console.print(title)
        if item.preview:
            console.print(Padding(Text(sanitize(item.preview), style="dim"), (0, 0, 0, 5)))
        _print_payload(item, number, can_choose, explained)
    for tip in tips or []:
        console.print(Text(f"  {sanitize(tip.title)}", style="yellow"))
        console.print(Padding(Text(sanitize(tip.preview), style="dim"), (0, 0, 0, 5)))
        console.print(Text(f"     {sanitize(tip.payload)}", style="cyan"), soft_wrap=True)
    hints = []
    if can_choose and any(item.runs for item in suggestions):
        hints.append("Type a number to run an idea marked [can run] in the sandbox.")
    if can_choose and any(_is_long(item) for item in suggestions):
        hints.append("Type s and a number, like s1, to read a whole script.")
    if hints:
        console.print()
        console.print(Text(" ".join(hints), style="green"))


def _is_long(item: Suggestion) -> bool:
    return len(item.payload.splitlines()) > MAX_SCRIPT_LINES


def _print_payload(
    item: Suggestion, number: int, can_choose: bool, explained: set | None = None
) -> None:
    """The command. A long script becomes what it does, since it would bury the next command.

    When the output isn't being read by a person who can ask for more, all of it is printed.
    """
    lines = sanitize(item.payload).splitlines()
    if can_choose and _is_long(item):
        steps = ", ".join(sanitize(recipe.title) for recipe in item.runs)
        if steps:
            console.print(Padding(Text(f"Runs: {steps}", style="cyan"), (0, 0, 0, 5)))
        console.print(Text(f"     {len(lines)} lines. Type s{number} to read it.", style="dim"))
        return
    for script_line in lines:
        console.print(Text(f"     {script_line}", style="cyan"), soft_wrap=True)
    if explained is not None and len(lines) == 1:
        notes = flag_notes.short_line(item.payload, explained)
        if notes:
            console.print(Padding(Text(sanitize(notes), style="dim"), (0, 0, 0, 5)))


def _choose(line: str, suggestions: list[Suggestion]) -> None:
    """Run the idea whose number was typed. This is the only thing here that runs anything."""
    choice = line.strip()
    if not choice:
        return
    show = choice[:1].casefold() == "s" and choice[1:].isdecimal()
    if show and 1 <= int(choice[1:]) <= len(suggestions):
        payload = suggestions[int(choice[1:]) - 1].payload
        for script_line in sanitize(payload).splitlines():
            console.print(Text(script_line, style="cyan"), soft_wrap=True)
        if flag_notes.enabled():
            for note in flag_notes.script_notes(payload):
                console.print(Text(f"{note.program} {note}", style="dim"))
        return
    explain = choice[:1].casefold() == "e" and choice[1:].isdecimal()
    if explain and 1 <= int(choice[1:]) <= len(suggestions):
        _explain_all(suggestions[int(choice[1:]) - 1].payload)
        return
    if not choice.isdecimal() or not 1 <= int(choice) <= len(suggestions):
        console.print(Text(f"There's no idea numbered {sanitize(choice)}.", style="yellow"))
        return
    item = suggestions[int(choice) - 1]
    if not item.runs:
        console.print(
            Text(
                "Athena won't run that one, because it needs more than the sandbox allows, like "
                "the network, your own files or root. Copy it instead, and check it first.",
                style="yellow",
            )
        )
        return
    _run(item)


_SOURCES = {"notes": "Athena's notes", "manual": "its manual page"}


def _explain_all(payload: str) -> None:
    """Every flag in an idea's commands, with where each meaning came from. Nothing is run.

    Meanings from manual pages appear only here, when asked for, and the source is always
    shown. A flag Athena can't explain says so, rather than getting a guess.
    """
    helper = parts.provider("command_help")
    shown = 0
    for line in payload.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if helper is None:
            rows = [(n.program, n.flag, n.meaning, "notes") for n in flag_notes.notes_for(line)]
        else:
            rows = [(e.program, e.flag, e.meaning, e.source) for e in helper.explain_all(line)]
        for program, flag, meaning, source in rows:
            shown += 1
            if meaning:
                text = f"{program} {flag}  {meaning}   (from {_SOURCES.get(source, source)})"
                console.print(Text(sanitize(text)), soft_wrap=True)
            else:
                text = f"{program} {flag}  Athena doesn't know this one. Try: man {program}"
                console.print(Text(sanitize(text), style="dim"), soft_wrap=True)
    if not shown:
        console.print(Text("There are no flags to explain in that one.", style="dim"))


def _run(item: Suggestion) -> None:
    """Run in a thread, so Ctrl+C can stop just this run and go back to watching."""
    console.print(
        Text(f"Running: {sanitize(item.title)}. Sandbox on: no network, no home folder.", "green")
    )
    console.print(Text("Ctrl+C stops it.", style="dim"))
    stop = threading.Event()
    found: list[Finding] = []

    def work() -> None:
        found.extend(cli_assist.run_suggestion(item, stop))

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    try:
        while thread.is_alive():
            thread.join(POLL_SECONDS)
    except KeyboardInterrupt:
        stop.set()
        thread.join()
        console.print(Text("Stopped that run. Still watching.", style="yellow"))
    print_findings(console, found, "It printed nothing.", details=True)
