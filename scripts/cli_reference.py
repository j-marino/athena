"""Writes the README's command reference from the CLI itself, so it lists every command and option.

    uv run python scripts/cli_reference.py          # update README.md
    uv run python scripts/cli_reference.py --check  # fail if README.md is out of date

The reference sits between the two marker comments in README.md.
"""

import argparse
import sys
from pathlib import Path

import typer.main
from typer._click.core import Context

from athena.cli import build_app
from athena.core.registry import discover

README = Path(__file__).resolve().parent.parent / "README.md"
START = "<!-- cli-reference:start -->"
END = "<!-- cli-reference:end -->"


def _cell(text: str) -> str:
    return " ".join((text or "").split()).replace("|", "\\|")


def _value(param, command) -> str:
    try:
        shown = str(param.display_type(Context(command))).strip("<>").upper()
    except (AttributeError, TypeError):
        shown = ""
    return {"STR": "TEXT", "": "VALUE"}.get(shown, shown)


def _help(text: str) -> list[str]:
    """Help text as Markdown: prose stays prose, and aligned listings become code blocks."""
    lines: list[str] = []
    for paragraph in text.strip().split("\n\n"):
        rows = paragraph.splitlines()
        if any("  " in row.strip() for row in rows[1:] or rows):
            heading = rows[0] if rows[0].rstrip().endswith(":") else ""
            body = rows[1:] if heading else rows
            if heading:
                lines += [f"**{heading.rstrip(':')}**", ""]
            lines += ["```", *body, "```", ""]
        else:
            lines += [" ".join(row.strip() for row in rows), ""]
    return lines


def _default(param) -> str:
    default = param.default
    if getattr(param, "is_flag", False) or default in (None, "", (), []):
        return ""
    if isinstance(default, (list, tuple)):
        default = ", ".join(map(str, default))
    return f" (default: `{default}`)"


def _arguments(command) -> list:
    return [p for p in command.params if type(p).__name__.endswith("Argument")]


def _options(command) -> list:
    return [
        p
        for p in command.params
        if type(p).__name__.endswith("Option") and not getattr(p, "hidden", False)
    ]


def _usage(path: str, command) -> str:
    parts = [path]
    if _options(command):
        parts.append("[OPTIONS]")
    for argument in _arguments(command):
        name = (argument.metavar or argument.name.upper()).strip("[]")
        if argument.nargs == -1:
            name += "..."
        parts.append(name if argument.required else f"[{name}]")
    if hasattr(command, "commands"):
        # Some groups do something on their own too, like athena opening the TUI.
        parts.append(
            "[COMMAND] [ARGS]..." if command.invoke_without_command else "COMMAND [ARGS]..."
        )
    return " ".join(parts)


def _describe(lines: list[str], path: str, command, depth: int) -> None:
    is_group = hasattr(command, "commands")
    heading = "###" if depth <= 1 else "####"
    lines += [f"{heading} `{path}`", ""]
    if command.help:
        lines += _help(command.help)
    lines += ["```", _usage(path, command), "```", ""]
    arguments = _arguments(command)
    if arguments:
        lines += ["| Argument | Description |", "|---|---|"]
        for argument in arguments:
            name = (argument.metavar or argument.name.upper()).strip("[]")
            optional = "" if argument.required else " (optional)"
            lines.append(f"| `{name}` | {_cell(argument.help)}{optional} |")
        lines.append("")
    options = _options(command)
    if options:
        lines += ["| Option | Description |", "|---|---|"]
        for option in options:
            names = sorted(option.opts, key=len) + list(option.secondary_opts)
            flag = ", ".join(f"`{name}`" for name in names)
            if not getattr(option, "is_flag", False):
                flag = flag.replace(f"`{names[-1]}`", f"`{names[-1]} {_value(option, command)}`")
            lines.append(f"| {flag} | {_cell(option.help)}{_default(option)} |")
        lines.append("")
    if command.epilog:
        lines += _help(command.epilog)
    if is_group:
        for name in command.list_commands(None):
            child = command.get_command(None, name)
            if child is not None and not child.hidden:
                _describe(lines, f"{path} {name}", child, depth + 1)


def reference() -> str:
    root = typer.main.get_command(build_app(discover()))
    lines = [
        "This reference is made from Athena's own --help, so it lists every command and option.",
        "Run `athena COMMAND --help` for the same in your terminal.",
        "",
    ]
    lines += ["| Command | What it does |", "|---|---|"]
    for path, command in _walk("athena", root):
        summary = _cell((command.help or "").strip().split("\n\n")[0])
        # GitHub links each heading by its text. The README's title already takes "#athena".
        name = f"`{path}`" if path == "athena" else f"[`{path}`](#{path.replace(' ', '-')})"
        lines.append(f"| {name} | {summary} |")
    lines.append("")
    _describe(lines, "athena", root, 0)
    return "\n".join(lines).rstrip() + "\n"


def _walk(path: str, command):
    yield path, command
    if hasattr(command, "commands"):
        for name in command.list_commands(None):
            child = command.get_command(None, name)
            if child is not None and not child.hidden:
                yield from _walk(f"{path} {name}", child)


def updated(text: str) -> str:
    if START not in text or END not in text:
        raise SystemExit(f"README.md needs the markers {START} and {END}.")
    before, rest = text.split(START, 1)
    _old, after = rest.split(END, 1)
    return f"{before}{START}\n{reference()}{END}{after}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="Fail if README.md is out of date.")
    options = parser.parse_args()
    current = README.read_text(encoding="utf-8")
    new = updated(current)
    if options.check:
        if new != current:
            print("README.md's command reference is out of date. Run:")
            print("  uv run python scripts/cli_reference.py")
            return 1
        return 0
    README.write_text(new, encoding="utf-8")
    print("Updated README.md's command reference.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
