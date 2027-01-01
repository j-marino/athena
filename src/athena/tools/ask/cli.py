"""Command-line interface for asking questions."""

import json
from typing import Annotated

import typer
from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from athena.core.agent_options import JsonOption
from athena.tools.ask.answering import respond

EXAMPLES = """\
Examples:
athena ask "who can ssh into my laptop"
athena ask "is this wifi safe"
athena ask "why is my computer slow"
athena ask "what does tar -x do"

There's no AI in this, and nothing leaves your machine. Your question is matched against a written
list, and the answer comes from the same read-only checks as athena overview. It shows which
question it matched, and when it isn't sure it says so, rather than guessing."""
console = Console()
# Options may come after the question too, where an agent puts them.
app = typer.Typer(epilog=EXAMPLES, context_settings={"allow_interspersed_args": True})


@app.callback(invoke_without_command=True)
def main(
    question: Annotated[list[str], typer.Argument(help="Your question, in plain English.")],
    as_json: JsonOption = False,
) -> None:
    """Ask a question in plain English. It's matched to written answers, without AI."""
    lines, data, code = respond(" ".join(question))
    if as_json:
        data = {**data, "answer": [text for _indent, text, _style in lines if text]}
        typer.echo(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        for indent, text, style in lines:
            console.print(Padding(Text(text, style=style), (0, 0, 0, indent), expand=False))
    raise typer.Exit(code)
