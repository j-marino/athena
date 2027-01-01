"""Command-line interface for the CTF tool."""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core import agent_output
from athena.core.agent_options import (
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
    flags,
)
from athena.core.recipe_scan import RecipeScanError, collect
from athena.core.report import DetailsOption, contract_finding, print_findings, print_json
from athena.domains.ctf.progress import Progress, ProgressError, save
from athena.tools.ctf.scan import ScanError, analyze_path

EXAMPLES = """\
Examples:
athena ctf analyze ~/ctf/chal                scan a challenge folder or file
athena ctf analyze . -r --flag-prefix MYCTF  include subfolders, and look for MYCTF{...}
athena ctf analyze chal --details            every explanation and command, not just the summary
athena ctf analyze chal --save chal.md       also save progress, for 'athena writeup chal.md'
athena ctf open ~/ctf/chal                   the same, in the TUI with the assistant on

Results are a short summary: the flags found, how Athena reached them, and where to start.
Challenge files are never run. Recipes run tools like binwalk in a sandbox."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
PathArgument = Annotated[str, typer.Argument(metavar="PATH", help="A challenge file or folder.")]
PrefixOption = Annotated[
    str, typer.Option("--flag-prefix", help="This competition's flag prefix, like MYCTF.")
]
RecursiveOption = Annotated[
    bool, typer.Option("--recursive", "-r", help="Scan inside subfolders too.")
]
NoRecipesOption = Annotated[
    bool, typer.Option("--no-recipes", help="Only Athena's own checks, without the recipes.")
]


@app.command()
def analyze(
    path: PathArgument,
    flag_prefix: PrefixOption = "",
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    save_to: Annotated[
        Path | None, typer.Option("--save", help="Also save progress to this Markdown file.")
    ] = None,
    recursive: RecursiveOption = False,
    no_recipes: NoRecipesOption = False,
    details: DetailsOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """Read challenge files for flags, clues and what to try next.

    The challenge files are never run. The CTF recipes run tools on them in a sandbox.
    """
    chosen = agent_output.resolve_format(fmt, as_json)
    try:
        findings = collect(
            "ctf", path, flag_prefix, analyze_path, recursive, with_recipes=not no_recipes
        )
    except (ScanError, RecipeScanError) as exc:
        if chosen == "agent":
            typer.echo(agent_output.error("ctf", "analyze", str(exc)), nl=False)
            raise typer.Exit(1) from exc
        err_console.print(Text(f"Error: {exc}", style="red"))
        raise typer.Exit(1) from exc
    if save_to is not None:
        try:
            save(Progress("ctf", path, flag_prefix, findings), save_to.expanduser())
        except ProgressError as exc:
            err_console.print(Text(f"Error: {exc}", style="red"))
            raise typer.Exit(1) from exc
    if chosen == "agent":
        text = agent_output.emit_findings(
            "ctf",
            "analyze",
            [contract_finding(item, "ctf") for item in findings],
            detail=str(detail),
            max_bytes=max_bytes,
            finding_id=finding,
            flags=flags(),
        )
        typer.echo(text, nl=False)
        return
    if chosen == "json":
        print_json(console, findings, "ctf", "analyze")
        return
    print_findings(console, findings, details=details)


@app.command("open")
def open_in_tui(
    path: Annotated[
        str | None, typer.Argument(metavar="[PATH]", help="A challenge file or folder.")
    ] = None,
    load: Annotated[
        Path | None, typer.Option(help="Load saved progress from this Markdown file.")
    ] = None,
) -> None:
    """Open the TUI in CTF mode, with the assistant on. Analyses a path, or loads saved progress."""
    from athena.tui.app import AthenaApp

    if load is not None:
        start = ("ctf", "load", str(load))
    elif path is not None:
        start = ("ctf", "analyze", path)
    else:
        start = ("ctf", "show", "")
    AthenaApp(assist=True, start=start).run()
