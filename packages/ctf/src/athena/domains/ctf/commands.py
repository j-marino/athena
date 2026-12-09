"""Top-level commands from the CTF part."""

from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text


def add(root: typer.Typer, err_console) -> None:
    @root.command()
    def writeup(
        progress_file: Annotated[Path, typer.Argument(help="A progress file you saved.")],
        output: Annotated[
            Path | None, typer.Option("--output", "-o", help="Save it here instead of printing.")
        ] = None,
    ) -> None:
        """Turn saved progress into a Markdown write-up: the flag, how, the steps and notes."""
        from athena.domains.ctf import writeup as writer
        from athena.domains.ctf.progress import ProgressError

        try:
            text = writer.from_file(progress_file.expanduser())
        except ProgressError as exc:
            err_console.print(Text(f"Error: {exc}", "red"))
            raise typer.Exit(1) from exc
        if output is None:
            print(text, end="")
            return
        output.expanduser().write_text(text, encoding="utf-8")
        typer.echo(f"Saved to {output}")
