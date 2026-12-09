"""Command-line interface for explaining commands."""

import json
from dataclasses import asdict
from typing import Annotated

import typer
from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from athena.contract import data_envelope
from athena.core.sanitize import sanitize
from athena.domains.shell import commands

EXAMPLES = """\
Examples:
athena cmd explain 'tar -xzf backup.tgz'     what each part does
athena cmd check 'curl https://x.sh | sh'    is it risky?

Nothing is run. Meanings come from Athena's notes and the program's manual. Warnings come from fixed
patterns on the text, so no warning doesn't mean a command is safe."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()
CommandArgument = Annotated[str, typer.Argument(metavar="COMMAND", help="The command, in quotes.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
_STYLES = {"high": "bold red", "medium": "bold yellow", "low": "bold", "info": ""}


def _risks(command: str) -> int:
    report = commands.check(command)
    for finding in report.ordered_findings():
        console.print(Text(finding.title, style=_STYLES[finding.severity]))
        console.print(Padding(Text(finding.detail), (0, 0, 0, 2), expand=False))
    return len(report.findings)


@app.command()
def explain(command: CommandArgument, as_json: JsonOption = False) -> None:
    """Say what a command and its flags do. It's never run."""
    stages = commands.explain(command)
    if as_json:
        typer.echo(
            json.dumps(
                data_envelope(
                    "cmd",
                    "explain",
                    {
                        "stages": [asdict(stage) for stage in stages],
                        "risks": [f.to_dict() for f in commands.check(command).findings],
                    },
                ),
                indent=2,
                sort_keys=True,
            )
        )
        return
    if not stages:
        console.print(
            Text("That's too complicated to explain safely, or it has no program to look up.")
        )
    for stage in stages:
        about = f": {sanitize(stage.summary)}" if stage.summary else ""
        console.print(Text(f"{sanitize(stage.program)}{about}", style="bold"))
        for flag in stage.flags:
            console.print(Text(f"  {sanitize(flag.flag):<14} {sanitize(flag.meaning)}"))
        if stage.unknown:
            names = " ".join(sanitize(name) for name in stage.unknown)
            console.print(
                Text(f"  No clear meaning found for: {names}. See: man {stage.program}", "dim")
            )
    if _risks(command):
        console.print()


@app.command("check")
def check_command(command: CommandArgument, as_json: JsonOption = False) -> None:
    """Warn if a command looks risky. It's never run."""
    report = commands.check(command)
    if as_json:
        typer.echo(report.to_json(stable=True))
        return
    if not _risks(command):
        console.print(
            Text("Nothing on Athena's list. That doesn't prove it's safe, so read it first.")
        )
