"""Command-line interface for recipes. In the TUI, press r and h on a section's page instead."""

import json
from dataclasses import asdict
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.contract import data_envelope
from athena.core import flag_notes, history, recipes, sandbox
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


JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]


def _emit(command: str, data: object) -> None:
    typer.echo(json.dumps(data_envelope("recipes", command, data), indent=2, sort_keys=True))


def _recipe_data(recipe: recipes.Recipe) -> dict:
    return {
        "name": recipe.name,
        "title": recipe.title,
        "about": recipe.about,
        "enabled": recipe.enabled,
        "origin": recipe.origin,
        "needs": list(recipe.needs),
        "missing_programs": recipe.missing_programs(),
        "missing_wordlists": recipe.missing_wordlists(),
    }


def _section_data(loaded: recipes.Section) -> dict:
    return {
        "recipes": [_recipe_data(recipe) for recipe in loaded.recipes],
        "problems": {str(file): problem for file, problem in loaded.problems.items()},
    }


def _section(name: str) -> recipes.Section:
    if not recipes.valid_section_name(name):
        _fail(f"{sanitize(name)} isn't a valid section name. Use lowercase letters, - and _.")
    return recipes.load_section(name)


@app.command("list")
def list_recipes(
    section: Annotated[str | None, typer.Argument(help="Only this section.")] = None,
    as_json: JsonOption = False,
) -> None:
    """List each section's recipes, and whether they're on."""
    names = [section] if section else recipes.section_names()
    if as_json:
        _emit("list", {name: _section_data(_section(name)) for name in names})
        return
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
def show(section: SectionArgument, name: NameArgument, as_json: JsonOption = False) -> None:
    """Print a recipe."""
    recipe = _section(section).get(name)
    if recipe is None:
        _fail(f"There's no recipe called {sanitize(name)} in {sanitize(section)}.")
    notes = flag_notes.script_notes(recipe.body) if flag_notes.enabled() else []
    if as_json:
        explain = [{"program": n.program, "flag": n.flag, "meaning": n.meaning} for n in notes]
        data = {**_recipe_data(recipe), "body": recipe.body, "explain": explain}
        _emit("show", data)
        return
    console.print(Text(f"# {recipe.path} ({recipe.origin})", style="dim"))
    console.print(Text(recipe.path.read_text(encoding="utf-8", errors="replace")))
    if notes:
        # Only Athena's own hand-written notes, so none of these can be wrong guesses.
        console.print(Text("What the flags mean:", style="bold"))
        for note in notes:
            console.print(Text(sanitize(f"  {note.program} {note}"), style="dim"))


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
def diff(section: SectionArgument, name: NameArgument, as_json: JsonOption = False) -> None:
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
    if as_json:
        _emit("diff", {"same": not text, "diff": sanitize(text)})
        return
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
        print_json(console, findings, "recipes", "run")
    else:
        print_findings(console, findings, "No recipe found anything.", details=details)


@app.command("history")
def show_history(
    section: SectionArgument,
    limit: Annotated[int, typer.Option("--limit", "-n", help="How many runs to show.")] = 20,
    output: Annotated[
        bool, typer.Option("--output", help="Include what each one printed.")
    ] = False,
    as_json: JsonOption = False,
) -> None:
    """What a section's recipes ran, newest first."""
    entries = history.load(section, max(1, limit))
    if as_json:
        rows = [{**asdict(entry), "status": entry.status} for entry in entries]
        if not output:
            rows = [{key: value for key, value in row.items() if key != "output"} for row in rows]
        _emit("history", rows)
        return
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
def where(as_json: JsonOption = False) -> None:
    """Print the folder your recipes go in."""
    if as_json:
        _emit("where", {"folder": str(recipes.user_dir())})
        return
    typer.echo(str(recipes.user_dir()))
