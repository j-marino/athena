"""athena --help is the full manual, with every command and option, like a man page."""

import typer.main
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover

runner = CliRunner()


def walk(command, path="athena"):
    yield path, command
    for name in getattr(command, "commands", {}):
        yield from walk(command.commands[name], f"{path} {name}")


def test_the_manual_has_every_command_and_option():
    app = build_app(discover())
    text = runner.invoke(app, ["--help"]).output
    assert text.startswith("ATHENA(1)")
    for section in ("NAME", "SYNOPSIS", "OPTIONS", "COMMANDS", "KEYS IN THE TUI", "FILES"):
        assert f"\n{section}\n" in text
    for path, command in walk(typer.main.get_command(app)):
        assert f"   {path}" in text, path
        for param in command.params:
            for flag in getattr(param, "opts", []):
                if flag.startswith("-"):
                    assert flag in text, f"{path} {flag}"
    assert "--rate FLOAT" in text and "Default: 10.0." in text
    assert runner.invoke(app, ["-h"]).output == text


def test_each_command_keeps_its_own_short_help():
    result = runner.invoke(build_app(discover()), ["ctf", "analyze", "--help"])
    assert result.exit_code == 0
    assert "ctf analyze [OPTIONS]" in result.output and "ATHENA(1)" not in result.output
