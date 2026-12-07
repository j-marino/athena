"""Command-line interface for the decode tool."""

import json
import sys
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.core.disclaimer import DISCLAIMER
from athena.core.sanitize import sanitize
from athena.tools.decode.detect import suggest

EXAMPLES = """\
Examples:
athena decode auto 'ZmxhZ3tleGFtcGxlfQ=='        base64, hex, base32, binary and more
athena decode auto "$(cat message.txt)"          peels every layer and shows each step
athena decode auto TEXT --flag-prefix MYCTF      also undoes ROT13 when it reveals MYCTF{...}
echo TEXT | athena decode auto -                 read from stdin"""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()


@app.callback()
def main() -> None:
    """Decode text and identify hashes."""


@app.command()
def auto(
    text: Annotated[str, typer.Argument(help="The text to decode, or - to read from stdin.")],
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    flag_prefix: Annotated[
        str, typer.Option("--flag-prefix", help="This competition's flag prefix, like MYCTF.")
    ] = "",
) -> None:
    """Work out how some text is encoded, and decode it, through as many layers as it has."""
    text = sys.stdin.read() if text == "-" else text
    results = suggest(text, flag_prefix)
    if as_json:
        report = [{"title": s.title, "value": s.payload, "note": s.preview} for s in results]
        console.file.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    elif not results:
        console.print("Nothing recognised.", markup=False)
    for result in [] if as_json else results:
        console.print(Text(result.title, style="bold"))
        console.print(Text(sanitize(result.payload or result.preview)))
        if result.payload and result.preview and "\n" in result.preview:
            console.print(Text(sanitize(result.preview), style="dim"))
    if not as_json:
        console.print(Text(DISCLAIMER, style="dim"))
