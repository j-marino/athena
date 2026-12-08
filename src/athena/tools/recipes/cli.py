"""Command-line interface for recipes. In the TUI, press r and h on a section's page instead."""

from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core import history, recipes, sandbox
from athena.core.recipe_scan import RecipeScanError, collect
from athena.core.report import DetailsOption, print_findings, print_json
from athena.core.sanitize import sanitize

EXAMPLES = """\
Examples:
athena recipes list                    every section's recipes, and which are on
athena recipes new forensics my-check  a recipe from a template, in a new section
athena recipes copy ctf binwalk        your own copy of one of Athena's, to change
athena recipes run ctf ~/ctf/chal      run only one section's recipes
athena recipes history ctf --output    what ran, and what it printed"""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
SectionArgument = Annotated[str, typer.Argument(help="A section, like ctf or steg.")]
NameArgument = Annotated[str, typer.Argument(help="The recipe's name, without .sh.")]


@app.callback()
def main() -> None:
    """Recipes are bash scripts that run tools on challenge files, in a sandbox.

    Yours are in ~/.config/athena/recipes/<section>/. A new folder there is a new section.
    """


def _fail(message: str) -> None:
    err_console.print(Text(f"Error: {message}", style="red"))
    raise typer.Exit(1)


def _section(name: str) -> recipes.Section:
    if not recipes.valid_section_name(name):
        _fail(f"{sanitize(name)} isn't a valid section name. Use lowercase letters, - and _.")
    return recipes.load_section(name)


@app.command("list")
def list_recipes(
    section: Annotated[str | None, typer.Argument(help="Only this section.")] = None,
) -> None:
    """List each section's recipes, and whether they're on."""
    names = [section] if section else recipes.section_names()
    if not names:
        console.print("There are no recipes yet.", markup=False)
    for name in names:
        loaded = _section(name)
        console.print(Text(f"{loaded.title} ({name})", style="bold"))
        for recipe in loaded.recipes:
            state = "on " if recipe.enabled else "off"
            missing = recipe.missing_programs() + [
                f"a {kind} wordlist" for kind in recipe.missing_wordlists()
            ]
            needs = f"  needs {', '.join(missing)}" if missing else ""
            line = f"  [{state}] {recipe.name}: {recipe.title}  ({recipe.origin}){needs}"
            console.print(Text(sanitize(line), style="dim" if not recipe.enabled else ""))
        for file, problem in loaded.problems.items():
            console.print(Text(sanitize(f"  [bad] {file}: {problem}"), style="red"))
    if not sandbox.available():
        console.print(
            Text("bubblewrap isn't installed, so recipes are only shown, not run.", "yellow")
        )


@app.command()
def show(section: SectionArgument, name: NameArgument) -> None:
    """Print a recipe."""
    recipe = _section(section).get(name)
    if recipe is None:
        _fail(f"There's no recipe called {sanitize(name)} in {sanitize(section)}.")
    console.print(Text(f"# {recipe.path} ({recipe.origin})", style="dim"))
    console.print(Text(recipe.path.read_text(encoding="utf-8", errors="replace")))


@app.command()
def copy(section: SectionArgument, name: NameArgument) -> None:
    """Copy one of Athena's recipes to your folder to change it, and print where it is."""
    recipe = _section(section).get(name)
    if recipe is None:
        _fail(f"There's no recipe called {sanitize(name)} in {sanitize(section)}.")
    if not recipe.builtin:
        typer.echo(str(recipe.path))
        return
    typer.echo(str(recipes.copy_for_editing(recipe)))


@app.command()
def diff(section: SectionArgument, name: NameArgument) -> None:
    """Show how your copy of a recipe differs from Athena's current version."""
    import difflib

    recipe = _section(section).get(name)
    original = recipes.BUILTIN_DIR / section / f"{name}{recipes.SUFFIX}"
    if recipe is None or recipe.builtin or not original.exists():
        _fail(f"{sanitize(name)} isn't a copy of one of Athena's recipes.")
    lines = difflib.unified_diff(
        original.read_text(encoding="utf-8").splitlines(keepends=True),
        recipe.path.read_text(encoding="utf-8").splitlines(keepends=True),
        f"Athena's {name}{recipes.SUFFIX}",
        f"yours ({recipe.path})",
    )
    text = "".join(lines)
    console.print(Text(sanitize(text) if text else "They're the same."))


@app.command()
def run(
    section: SectionArgument,
    path: Annotated[str, typer.Argument(metavar="PATH", help="A file or folder.")],
    flag_prefix: Annotated[
        str, typer.Option("--flag-prefix", help="This competition's flag prefix.")
    ] = "",
    recursive: Annotated[
        bool, typer.Option("--recursive", "-r", help="Scan inside subfolders too.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    details: DetailsOption = False,
) -> None:
    """Run only a section's recipes on a file or folder. The files themselves are never run."""
    _section(section)
    try:
        findings = collect(section, path, flag_prefix, None, recursive)
    except RecipeScanError as exc:
        _fail(str(exc))
    if as_json:
        print_json(console, findings)
    else:
        print_findings(console, findings, "No recipe found anything.", details=details)


@app.command("history")
def show_history(
    section: SectionArgument,
    limit: Annotated[int, typer.Option("--limit", "-n", help="How many runs to show.")] = 20,
    output: Annotated[
        bool, typer.Option("--output", help="Include what each one printed.")
    ] = False,
) -> None:
    """What a section's recipes ran, newest first."""
    entries = history.load(section, max(1, limit))
    if not entries:
        console.print("Nothing has run in this section yet.", markup=False)
    for entry in entries:
        console.print(Text(f"{entry.time}  {entry.title} ({entry.recipe})  {entry.status}", "bold"))
        console.print(Text(f"  {entry.file}"))
        for command in entry.commands:
            console.print(Text(f"  $ {command}", style="dim"))
        if output and entry.output:
            console.print(Text(entry.output))


@app.command()
def new(section: SectionArgument, name: NameArgument) -> None:
    """Make a new recipe from a template, and print where it is. A new section is made too."""
    _section(section)
    name = name.removesuffix(recipes.SUFFIX)
    if not recipes.valid_recipe_name(name):
        _fail("Use letters, numbers, dots, dashes and underscores in the name.")
    file = recipes.user_dir() / section / f"{name}{recipes.SUFFIX}"
    if file.exists():
        _fail(f"{file} already exists.")
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(recipes.new_recipe_text(name.replace("-", " ").capitalize()))
    typer.echo(str(file))  # Plain, so it can be used in a script without wrapping.


def _set_enabled(section: str, name: str, enabled: bool) -> None:
    if _section(section).get(name) is None:
        _fail(f"There's no recipe called {sanitize(name)} in {sanitize(section)}.")
    marker = recipes.user_dir() / section / f"{name}{recipes.DISABLED_SUFFIX}"
    if enabled:
        marker.unlink(missing_ok=True)
    else:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    console.print(f"{name} is {'on' if enabled else 'off'}.", markup=False)


@app.command()
def enable(section: SectionArgument, name: NameArgument) -> None:
    """Turn a recipe on."""
    _set_enabled(section, name, True)


@app.command()
def disable(section: SectionArgument, name: NameArgument) -> None:
    """Turn a recipe off. Athena's own recipes stay where they are."""
    _set_enabled(section, name, False)


@app.command()
def where() -> None:
    """Print the folder your recipes go in."""
    typer.echo(str(recipes.user_dir()))
