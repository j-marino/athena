"""The same `athena agent` commands on the main command line, so help and the manual list them.

`athena.fast_cli` normally runs them without loading this.
"""

from pathlib import Path
from typing import Annotated

import typer

from athena.core import agent_cli, board, crew_cli, grants_cli
from athena.core.agent_options import Format, FormatOption, JsonOption


def _run(argv: list[str], as_json: bool, fmt: Format | None) -> None:
    argv += ["--json"] if as_json else []
    argv += ["--format", fmt.value] if fmt else []
    raise typer.Exit(agent_cli.run_agent(argv))


def build() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True)

    @app.command()
    def instructions(
        target: Annotated[
            str, typer.Option("--target", help="agents, claude, gemini, cursor or skill.")
        ] = "agents",
        write: Annotated[
            Path | None, typer.Option("--write", help="Save to a new file. Never overwrites.")
        ] = None,
        as_json: JsonOption = False,
        fmt: FormatOption = None,
    ) -> None:
        """A short note to give an AI agent about using Athena."""
        argv = ["instructions", f"--target={target}"]
        argv += [f"--write={write}"] if write else []
        _run(argv, as_json, fmt)

    @app.command()
    def find(
        words: Annotated[list[str], typer.Argument(help="What you want to do, in a few words.")],
        as_json: JsonOption = False,
        fmt: FormatOption = None,
    ) -> None:
        """Which command does a job, in up to five lines."""
        argv = ["find", *(["--json"] if as_json else []), *(["--format", fmt.value] if fmt else [])]
        raise typer.Exit(agent_cli.run_agent([*argv, "--", *words]))

    @app.command()
    def stats(as_json: JsonOption = False, fmt: FormatOption = None) -> None:
        """How much shorter agent output has been."""
        _run(["stats"], as_json, fmt)

    @app.command()
    def task(
        action: Annotated[
            str, typer.Argument(help=f"One of: {', '.join(board.ACTIONS)}.")
        ] = "list",
        words: Annotated[
            list[str] | None,
            typer.Argument(help="A task's id, like t3, and a note, or a new task's title."),
        ] = None,
        detail: Annotated[
            str, typer.Option("--detail", help="With add, everything an agent needs to know.")
        ] = "",
        after: Annotated[
            list[str] | None, typer.Option("--after", help="With add, a task that comes first.")
        ] = None,
        files: Annotated[
            list[str] | None,
            typer.Option("--files", help="A file or folder it changes, to warn of clashes."),
        ] = None,
        area: Annotated[
            str, typer.Option("--area", help="With add, the group it belongs to, like api.")
        ] = "",
        plan: Annotated[
            str | None, typer.Option("--from", help="With add, many tasks from a JSON file, or -.")
        ] = None,
        then_next: Annotated[
            bool, typer.Option("--next", help="With done, take the next task too.")
        ] = False,
        who: Annotated[str, typer.Option("--as", help="Your name on the board.")] = "",
        as_json: JsonOption = False,
        fmt: FormatOption = None,
    ) -> None:
        """A task board for agents sharing a project, so no two take the same task."""
        argv = ["task", f"--detail={detail}", f"--as={who}"]
        argv += [f"--after={name}" for name in after or []]
        argv += [f"--files={name}" for name in files or []]
        argv += [f"--area={area}"] if area else []
        argv += [f"--from={plan}"] if plan else []
        argv += ["--next"] if then_next else []
        argv += ["--json"] if as_json else []
        argv += ["--format", fmt.value] if fmt else []
        raise typer.Exit(agent_cli.run_agent([*argv, "--", action, *(words or [])]))

    @app.command()
    def crew(
        action: Annotated[
            str, typer.Argument(help=f"One of: {', '.join(crew_cli.ACTIONS)}.")
        ] = "status",
        tasks: Annotated[
            list[str] | None, typer.Argument(help="With run, only these tasks, like t3.")
        ] = None,
        workers: Annotated[int, typer.Option("--workers", help="How many at once.")] = 2,
        runs: Annotated[int, typer.Option("--runs", help="How many in all.")] = 20,
        minutes: Annotated[int, typer.Option("--minutes", help="The longest run.")] = 20,
        dollars: Annotated[float, typer.Option("--dollars", help="The most per run.")] = 1.0,
        hours: Annotated[int, typer.Option("--hours", help="How long it stays on.")] = 24,
        model: Annotated[str, typer.Option("--model", help="Which Claude model.")] = "haiku",
        check: Annotated[
            str, typer.Option("--check", help="What must pass before a task is done.")
        ] = "",
        allow: Annotated[
            list[str] | None, typer.Option("--allow", help="A command they may run.")
        ] = None,
        as_json: JsonOption = False,
        fmt: FormatOption = None,
    ) -> None:
        """Start agents on the board's tasks. Off until you turn it on, with limits."""
        argv = ["crew", f"--workers={workers}", f"--runs={runs}", f"--minutes={minutes}"]
        argv += [f"--dollars={dollars}", f"--hours={hours}", f"--model={model}"]
        argv += [f"--check={check}"] if check else []
        argv += [f"--allow={words}" for words in allow or []]
        argv += ["--json"] if as_json else []
        argv += ["--format", fmt.value] if fmt else []
        raise typer.Exit(agent_cli.run_agent([*argv, "--", action, *(tasks or [])]))

    @app.command()
    def allow(
        action: Annotated[
            str, typer.Argument(help=f"One of: {', '.join(grants_cli.ACTIONS)}.")
        ] = "status",
        target: Annotated[str, typer.Argument(help="With scan, the range.")] = "",
        uses: Annotated[int, typer.Option("--uses", help="How many times. At most 20.")] = 3,
        minutes: Annotated[int, typer.Option("--minutes", help="For how long. At most 1440.")] = 60,
        as_json: JsonOption = False,
        fmt: FormatOption = None,
    ) -> None:
        """Let agents scan your network or apply small fixes, for a while. Asks a person first."""
        argv = ["allow", f"--uses={uses}", f"--minutes={minutes}"]
        argv += ["--json"] if as_json else []
        argv += ["--format", fmt.value] if fmt else []
        raise typer.Exit(agent_cli.run_agent([*argv, "--", action, *([target] if target else [])]))

    @app.command()
    def hook(
        setup: Annotated[
            bool, typer.Option("--setup", help="Print the settings that turn it on.")
        ] = False,
    ) -> None:
        """Tell an agent when it repeats a failing command. Its own tools run this, not you."""
        raise typer.Exit(agent_cli.run_agent(["hook", *(["--setup"] if setup else [])]))

    return app
