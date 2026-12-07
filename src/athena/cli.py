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
        theme: Annotated[
            str | None,
            typer.Option("--theme", help="A colour scheme for this time, like nord. T changes it."),
        ] = None,
    ) -> None:
        for name, reason in failures.items():
            err_console.print(Text(f"Warning: couldn't load tool '{name}': {reason}", "yellow"))
        if ctx.invoked_subcommand is None:
            from athena.core.recipes import section_names
            from athena.tui.app import AthenaApp

            AthenaApp(
                discovery, assist=assist, welcome=True, sections=section_names(), theme=theme
            ).run()

    @root.command()
    def update(
        yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
    ) -> None:
        """Pull the latest Athena and reinstall it. Your recipes and wordlists are kept."""
        from athena.core import update as updater

        try:
            source = updater.find_source()
            changed = updater.local_changes(source)
            if changed:
                err_console.print(
                    Text(f"{source.folder} has changes of yours, so it wasn't updated:", "red")
                )
                for line in changed:
                    err_console.print(Text(f"  {line}"))
                raise typer.Exit(1)
            for recipe in updater.misplaced_recipes(source):
                err_console.print(
                    Text(
                        f"Note: {recipe} is inside Athena's folder. Move it to your own recipes "
                        "folder (athena recipes where) so it's safe.",
                        "yellow",
                    )
                )
            print(f"This pulls {source.folder} and reinstalls it with uv.")
            if not yes and not typer.confirm("Update now?"):
                raise typer.Exit(0)
            print(updater.pull(source).strip())
            updater.reinstall(source)
        except updater.UpdateError as exc:
            err_console.print(Text(f"Error: {exc}", "red"))
            raise typer.Exit(1) from exc
        print("Updated. Your recipes, wordlists, history and progress were left as they are.")

    from athena import assist_cli

    root.add_typer(
        assist_cli.build(discovery),
        name="assist",
        help="Suggest commands for what you run in your other terminals.",
    )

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
