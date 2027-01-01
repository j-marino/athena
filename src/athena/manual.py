"""The manual shown by `athena --help`: every command, argument and option, like a man page.

It's built from the CLI's own commands, so it always matches them. In a terminal it opens in
your pager, like `man`. Each command's own `--help` still shows just that command.
"""

import os
import pydoc
import shutil
import sys
import textwrap

import typer.main

INDENT = "       "
WIDTH = max(60, min(100, shutil.get_terminal_size((100, 24)).columns - 1))
TERM_COLUMN = len(INDENT) + 24  # Where descriptions start, after an option's name.
TUI_KEYS = (
    (
        "Everywhere",
        "arrows and Enter move and choose, Tab moves between parts of a page, "
        "A assistant, T colour scheme, q quit",
    ),
    (
        "CTF and Steg",
        "p path (Tab completes it), Enter scan, R subfolders on or off, F5 scan again, x stop",
    ),
    (
        "A finding",
        "y copy its flag or commands, c copy its file's path, d mark done, n add a "
        "note, o or ? lesson and links, v view its image, a open its saved files",
    ),
    (
        "A challenge",
        "s save progress, l load it, w write a write-up, r recipes, h what the recipes ran",
    ),
    ("Web", "u address, i inspect, d discover, w wordlist, b open in browser, s scope"),
    ("Wordlists", "g download, u use for recipes, x remove"),
    (
        "Agent tasks",
        "a add, c copy a prompt for your agent, n note, x done, r release, p next project",
    ),
    (
        "Agent memory",
        "m map or list, f filter, / search, v trust, d demote, g linked note, s sync, c copy id",
    ),
)
FILES = (
    ("~/.config/athena/recipes/SECTION/", "your recipes. A new folder is a new section"),
    ("~/.config/athena/themes/", "your colour schemes, as TOML files"),
    ("~/.config/athena/settings.json", "your choices, like the colour scheme"),
    ("~/.config/athena/web-scope.json", "the hosts you're allowed to test"),
    ("~/.local/share/athena/wordlists/KIND/", "wordlists, Athena's and your own"),
    ("~/.local/share/athena/artifacts/", "files recipes saved, like spectrograms"),
    ("~/.local/share/athena/history/", "what each section's recipes ran"),
    ("~/.local/share/athena/ctf/", "saved progress and write-ups"),
    ("~/.local/share/athena/learn/", "shapes and counts, if you turned on tips"),
    ("~/.local/share/athena/collected/", "what athena collect saved"),
    (
        "~/.local/share/athena/library/",
        "notes your agents keep. A project's are in .athena/library",
    ),
    ("~/.local/share/athena/boards/", "the tasks your agents share, one file per project"),
    ("~/.config/athena/fleet.json", "the machines you enrolled, and where check-ins go"),
    ("~/.local/state/athena/fleet/", "the newest check-in of each of your machines"),
    ("~/.local/share/athena/fleet/", "files you took from Taildrop"),
    (
        "~/.cache/athena/flag-notes/",
        "meanings read from manual pages, never commands. Safe to delete",
    ),
)


def _wrap(text: str, indent: str = INDENT) -> list[str]:
    lines = []
    for paragraph in text.strip().split("\n\n"):
        rows = paragraph.splitlines()
        if len(rows) > 1 and any("  " in row.strip() for row in rows[1:]):
            lines += [indent + row.rstrip() for row in rows]  # An aligned listing, kept as is.
        else:
            joined = " ".join(row.strip() for row in rows)
            lines += textwrap.wrap(joined, WIDTH, initial_indent=indent, subsequent_indent=indent)
        lines.append("")
    return lines


def _value(param, _command) -> str:
    shown = str(getattr(getattr(param, "type", None), "name", "")).strip("<>").upper()
    return {"STR": "TEXT", "": "VALUE"}.get(shown, shown)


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
        parts.append("[COMMAND]" if command.invoke_without_command else "COMMAND")
    return " ".join(parts)


def _option_name(option, command) -> str:
    names = sorted(option.opts, key=len) + list(option.secondary_opts)
    shown = ", ".join(names)
    if not getattr(option, "is_flag", False):
        shown += f" {_value(option, command)}"
    return shown


def _default(option) -> str:
    default = option.default
    if getattr(option, "is_flag", False) or default in (None, "", (), []):
        return ""
    return f" Default: {default}."


def _entry(name: str, text: str) -> list[str]:
    """A term and its description, like a man page's option list."""
    lead = INDENT + name
    body = textwrap.wrap(" ".join(text.split()), WIDTH - TERM_COLUMN) or [""]
    pad = " " * TERM_COLUMN
    if len(lead) <= TERM_COLUMN - 2:
        return [f"{lead:<{TERM_COLUMN}}{body[0]}"] + [pad + line for line in body[1:]]
    return [lead] + [pad + line for line in body]


def _command(lines: list[str], path: str, command) -> None:
    if (
        hasattr(command, "commands")
        and not command.invoke_without_command
        and not _arguments(command)
        and not _options(command)
    ):
        # A group like 'athena ctf': its commands follow, each with everything they take.
        lines.append(f"   {path}")
        lines += _wrap(command.help or "", INDENT)
    else:
        lines.append(f"   {_usage(path, command)}")
        lines += _wrap(command.help or "", INDENT)
        for argument in _arguments(command):
            name = (argument.metavar or argument.name.upper()).strip("[]")
            optional = " Optional." if not argument.required else ""
            lines += _entry(name, f"{argument.help or ''}{optional}")
        for option in _options(command):
            lines += _entry(_option_name(option, command), f"{option.help or ''}{_default(option)}")
        if _arguments(command) or _options(command):
            lines.append("")
    if command.epilog and path != "athena":
        lines += _wrap(command.epilog, INDENT)
    if hasattr(command, "commands"):
        for name in command.list_commands(None):
            child = command.get_command(None, name)
            if child is not None and not child.hidden:
                _command(lines, f"{path} {name}", child)


def render(app: typer.Typer) -> str:
    root = typer.main.get_command(app)
    intro = (root.help or "").strip().split("\n\n")
    lines = [
        "ATHENA(1)",
        "",
        "NAME",
        f"{INDENT}athena - {' '.join(intro[0].split()).split('. ')[0].rstrip('.')}",
        "",
        "SYNOPSIS",
        f"{INDENT}athena [--assist] [--theme NAME]          open the TUI",
        f"{INDENT}athena COMMAND [OPTIONS] [ARGS]...        use one tool from the command line",
        f"{INDENT}athena COMMAND --help                     help for just that command",
        "",
        "DESCRIPTION",
        *_wrap("\n\n".join(intro)),
        "OPTIONS",
    ]
    for option in _options(root):
        lines += _entry(_option_name(option, root), option.help or "")
    lines += ["", "COMMANDS"]
    for name in root.list_commands(None):
        child = root.get_command(None, name)
        if child is not None and not child.hidden:
            _command(lines, f"athena {name}", child)
    lines.append("KEYS IN THE TUI")
    for place, keys in TUI_KEYS:
        lines += _entry(place, keys)
    lines += ["", "FILES"]
    for path, what in FILES:
        lines += _entry(path, what)
    lines += [
        "",
        "SAFETY",
        *_wrap(
            "Athena never runs challenge files. Its own checks only read them, and archives are "
            "read in memory, never extracted to disk. Tools like binwalk run only in a "
            "bubblewrap sandbox, with no network and no access to your files. The web tool only "
            "contacts hosts you added to your scope. Suggested commands are only shown, never "
            "run: check them before you run them, and run challenge binaries only in a VM."
        ),
        "SEE ALSO",
        f"{INDENT}README.md, for installing and the ideas behind each tool.",
        "",
    ]
    return "\n".join(line.rstrip() for line in lines) + "\n"


def show(app: typer.Typer) -> None:
    """Print the manual, through a pager in a terminal, like `man`."""
    text = render(app)
    if sys.stdout.isatty() and shutil.which(os.environ.get("PAGER", "less").split()[0] or "less"):
        os.environ.setdefault("LESS", "FRX")  # Quit if it fits on one screen, and keep colours.
        pydoc.pager(text)
    else:
        sys.stdout.write(text)
