"""The same `athena agent` commands on the main command line, so help and the manual list them.

`athena.fast_cli` normally runs them without loading this.
"""

from pathlib import Path
from typing import Annotated

import typer

from athena.core import agent_cli
from athena.core.agent_options import Format, FormatOption

JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]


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
    def stats(as_json: JsonOption = False, fmt: FormatOption = None) -> None:
        """How much shorter agent output has been."""
        _run(["stats"], as_json, fmt)

    return app
