"""Command-line interface for wordlists."""

from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core import wordlists
from athena.core.wordlists import WordlistError

EXAMPLES = """\
Examples:
athena wordlists list                    what's available, and what you have
athena wordlists get rockyou             download one, checked against its SHA-256
athena wordlists get --kind web-content  the default list of a kind
john --wordlist="$(athena wordlists path passwords)" hash.txt

Your own lists go in ~/.local/share/athena/wordlists/<kind>/ and are never changed."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)


@app.callback()
def main() -> None:
    """Wordlists for passwords, usernames, web paths, subdomains, fuzzing and APIs.

    They're kept in ~/.local/share/athena/wordlists/<kind>/. Put your own files there too:
    Athena uses them, and never changes or removes them.
    """


def _fail(message: str) -> None:
    err_console.print(Text(f"Error: {message}", style="red"))
    raise typer.Exit(1)


def size(count: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if count < 1024 or unit == "GB":
            return f"{count:.0f} {unit}" if unit == "bytes" else f"{count:.1f} {unit}"
        count /= 1024
    return str(count)


@app.command("list")
def list_wordlists(
    kind: Annotated[str | None, typer.Argument(help="Only this kind, like passwords.")] = None,
) -> None:
    """List the wordlists Athena can download, and the ones you have."""
    have = wordlists.installed()
    downloaded = {item.entry.name: item for item in have if item.entry}
    for category, about in wordlists.CATEGORIES.items():
        if kind and category != kind:
            continue
        chosen = wordlists.chosen(category)
        console.print(Text(f"{category}: {about}", style="bold"))
        for entry in (e for e in wordlists.catalogue() if e.category == category):
            item = downloaded.get(entry.name)
            state = "have" if item else "    "
            if item and item.outdated:
                state = "old "
            mark = " *" if item and chosen == item.path else ""
            line = (
                f"  [{state}] {entry.name}: {entry.title}, {entry.lines:,} lines, "
                f"{size(entry.bytes)}{' (default)' if entry.default else ''}{mark}"
            )
            console.print(Text(line, style="" if item else "dim"))
        for item in (i for i in have if i.category == category and i.entry is None):
            mark = " *" if chosen == item.path else ""
            console.print(Text(f"  [mine] {item.path.name}{mark}"))
    console.print(
        Text("* is the one recipes use. 'old' means Athena has a newer version.", style="dim")
    )


@app.command()
def get(
    names: Annotated[list[str] | None, typer.Argument(help="Wordlist names, like rockyou.")] = None,
    category: Annotated[
        str | None, typer.Option("--kind", help="Get the default list of this kind.")
    ] = None,
) -> None:
    """Download wordlists from Athena's list. Each is checked against its SHA-256."""
    if not names and not category:
        _fail("Name a wordlist, like 'athena wordlists get rockyou', or use --kind passwords.")
    try:
        entries = [wordlists.find(name) for name in names or []]
        if category:
            entries += [e for e in wordlists.catalogue() if e.category == category and e.default]
        for entry in entries:
            console.print(f"Downloading {entry.name} ({size(entry.bytes)})...", markup=False)
            path = wordlists.download(entry)
            typer.echo(f"  saved to {path}")
    except WordlistError as exc:
        _fail(str(exc))


@app.command()
def remove(name: Annotated[str, typer.Argument(help="A wordlist Athena downloaded.")]) -> None:
    """Remove a wordlist Athena downloaded. Your own files are never removed."""
    try:
        path = wordlists.remove(name)
    except WordlistError as exc:
        _fail(str(exc))
    console.print(f"Removed {path}", markup=False, highlight=False)


@app.command()
def default(
    kind: Annotated[str, typer.Argument(help="A kind, like passwords.")],
    file: Annotated[str, typer.Argument(help="A file in that kind's folder, yours or Athena's.")],
) -> None:
    """Choose the list recipes use for a kind."""
    try:
        path = wordlists.set_default(kind, file)
    except WordlistError as exc:
        _fail(str(exc))
    console.print(f"Recipes now use {path} for {kind}.", markup=False, highlight=False)


@app.command()
def path(kind: Annotated[str, typer.Argument(help="A kind, like passwords.")]) -> None:
    """Print the path of the list recipes use for a kind, for your own commands."""
    chosen = wordlists.chosen(kind)
    if chosen is None:
        _fail(f"There's no {kind} wordlist yet. Try 'athena wordlists get --kind {kind}'.")
    typer.echo(str(chosen))


@app.command()
def where() -> None:
    """Print the folder wordlists are kept in."""
    typer.echo(str(wordlists.root()))
