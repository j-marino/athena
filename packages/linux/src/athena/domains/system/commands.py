"""Top-level commands from the Linux part."""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text


def add(root: typer.Typer, err_console) -> None:
    @root.command()
    def collect(
        print_only: Annotated[
            bool, typer.Option("--print", help="Show what would be saved, without saving it.")
        ] = False,
        forget: Annotated[bool, typer.Option("--forget", help="Delete what was saved.")] = False,
    ) -> None:
        """With sudo: gather what only root can read, for the overview. It changes nothing."""
        from athena.domains.system.overview import root_collect

        if forget:
            found = root_collect.forget()
            print("Deleted it." if found else "There was nothing saved.")
            return
        try:
            data, file = root_collect.run(print_only)
        except root_collect.CollectError as exc:
            err_console.print(Text(str(exc), "red"))
            raise typer.Exit(1) from exc
        if file is None:
            print(json.dumps(data, indent=1, sort_keys=True))
            return
        print(f"Saved to {file}. It's only readable by you. Now run: athena overview")

    @root.command("debug-bundle")
    def debug_bundle(
        output: Annotated[Path, typer.Option("--output", "-o", help="Where to save it.")] = Path(
            "athena-debug.json"
        ),
    ) -> None:
        """Save what Athena saw, with personal details taken out, to share when asking for help."""
        from athena.domains.system.overview import bundle

        try:
            file = bundle.write(output.expanduser())
        except FileExistsError as exc:
            err_console.print(Text(f"{output} already exists, so it wasn't changed.", "red"))
            raise typer.Exit(1) from exc
        print(f"Saved to {file}. Only you can read it, and nothing was sent anywhere.")
        print("Personal details are taken out by matching what's known, so read it before sharing.")
