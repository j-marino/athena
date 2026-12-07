"""`athena assist`: suggestions for what you're doing in your other terminals, on the command line.

Run it in a spare terminal or split pane. It prints ideas for each command you run elsewhere.
"""

import os
import time
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core import cli_assist, terminal
from athena.core.registry import Discovery
from athena.core.sanitize import sanitize
from athena.core.suggestion import COPY, Suggestion

console = Console()
err_console = Console(stderr=True)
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
            "athena assist status    whether the hook is installed and watching\n\n"
            "Only commands are seen, after you run them, never their output. A command\n"
            "starting with a space is skipped."
        ),
    )

    @app.callback(invoke_without_command=True)
    def watch(ctx: typer.Context) -> None:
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
        try:
            with terminal.Watcher() as watcher:
                console.print(
                    Text(
                        "Watching the commands you run in your terminals. Nothing is run. "
                        "Ctrl+C stops.",
                        style="dim",
                    )
                )
                while True:
                    for command in watcher.read():
                        _print(command, _suggestions(discovery, command, session))
                    time.sleep(0.3)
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
    def status() -> None:
        """Show whether the hook is installed, and whether an assistant is watching."""
        shells = terminal.installed_shells()
        console.print(f"Hook installed for: {', '.join(shells) or 'none'}", markup=False)
        try:
            watching = (terminal.runtime_dir() / "on").exists()
        except terminal.TerminalError as exc:
            _fail(str(exc))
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
        except Exception:  # noqa: BLE001 - one tool's detector failing shouldn't stop the rest
            continue
    return found


def _print(command: terminal.Command, suggestions: list[Suggestion]) -> None:
    failed = f"  (exit {command.exit_code})" if command.failed else ""
    console.print(Text(f"\n$ {command.text}{failed}", style="bold"))
    if not suggestions:
        console.print(Text("  No ideas for this one.", style="dim"))
    for number, item in enumerate(suggestions, 1):
        console.print(Text(f"  {number}. {sanitize(item.title)}", style="cyan"))
        if item.preview:
            console.print(Text(f"     {sanitize(item.preview)}", style="dim"))
        if item.action == cli_assist.SAVE_RECIPE:
            console.print(Text("     Save it with 'athena recipes new', or from the TUI:", "dim"))
        for line in sanitize(item.payload).splitlines():
            console.print(Text(f"     {line}"))
