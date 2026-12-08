"""Every command and option people may already use has to keep working.

New ones are fine. If one is removed on purpose, update the list with:
UPDATE_CLI_TREE=1 uv run pytest tests/test_cli_compat.py
"""

import json
import os
from pathlib import Path

import typer.main

from athena.cli import build_app
from athena.core.registry import discover

SAVED = Path(__file__).parent / "cli_tree.json"


def walk(command, path=()):
    """Every command's path, with its options and arguments, the way the manual walks them."""
    options = sorted(opt for param in command.params for opt in param.opts)
    yield " ".join(path), options
    for name, child in sorted(getattr(command, "commands", {}).items()):
        yield from walk(child, (*path, name))


def current_tree():
    return dict(walk(typer.main.get_command(build_app(discover()))))


def test_no_command_or_option_was_removed():
    tree = current_tree()
    if os.environ.get("UPDATE_CLI_TREE"):
        SAVED.write_text(json.dumps(tree, indent=1, sort_keys=True) + "\n")
    missing = {}
    for command, options in json.loads(SAVED.read_text()).items():
        gone = sorted(set(options) - set(tree.get(command, []))) if command in tree else ["(all)"]
        if gone:
            missing[command] = gone
    assert missing == {}
