"""Command-line entry point. Each tool's commands sit under its own name."""

from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core.registry import Discovery, discover


def build_app(discovery: Discovery) -> typer.Typer:
    root = typer.Typer(
        add_completion=False,
        help="Reconnaissance, OSINT and CTF toolkit. Run without a command to open the TUI.",
    )
    err_console = Console(stderr=True)

    @root.callback(invoke_without_command=True)
    def main(
        ctx: typer.Context,
        assist: Annotated[
            bool, typer.Option("--assist", help="Start the TUI with the clipboard assistant on.")
        ] = False,
    ) -> None:
        for name, reason in failures.items():
            err_console.print(Text(f"Warning: couldn't load tool '{name}': {reason}", "yellow"))
        if ctx.invoked_subcommand is None:
            from athena.tui.app import AthenaApp

            AthenaApp(discovery, assist=assist, welcome=True).run()

    failures = dict(discovery.failures)
    for tool in discovery.tools:
        if tool.cli is None:
            continue
        try:
            root.add_typer(tool.cli(), name=tool.name, help=tool.description)
        # A tool's CLI can fail in any way, and that shouldn't stop the other tools.
        except Exception as exc:
            failures[tool.name] = f"{type(exc).__name__}: {exc}"
    return root


app = build_app(discover())
