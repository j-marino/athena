import io

import pytest
from rich.console import Console

from athena import assist_cli
from athena.core.suggestion import COPY, Suggestion
from athena.core.terminal import Command


@pytest.fixture
def out(monkeypatch):
    buffer = io.StringIO()
    monkeypatch.setattr(assist_cli, "console", Console(file=buffer, width=100))
    return buffer


def idea(**options):
    return Suggestion("assist", "An idea", COPY, "strings a.bin", "Why it helps.", **options)


def test_each_command_starts_under_a_heavy_line(out):
    assist_cli._print(Command("1", 0, "/tmp", "file a.bin"), [idea()])
    assist_cli._print(Command("1", 2, "/tmp", "file b.bin"), [])
    text = out.getvalue()
    assert sum("=" * 30 in line for line in text.splitlines()) == 2
    assert text.index("=" * 30) < text.index("$ file a.bin")
    assert "$ file b.bin   exit 2" in text


def test_ideas_are_separated_and_marked_when_they_can_run(out):
    runnable = idea(runs=("a recipe",), run_file="/tmp/a.bin")
    assist_cli._print(Command("1", 0, "/tmp", "file a.bin"), [idea(), runnable], True)
    text = out.getvalue()
    assert "-" * 30 in text
    assert "[can run]" in text and "Type a number" in text


def test_only_a_typed_number_of_a_runnable_idea_runs(out, monkeypatch):
    ran = []
    monkeypatch.setattr(assist_cli, "_run", ran.append)
    copy_only, runnable = idea(), idea(runs=("a recipe",), run_file="/tmp/a.bin")
    for line in ("\n", "hello\n", "9\n", "0\n", "1\n"):
        assist_cli._choose(line, [copy_only, runnable])
    assert ran == []
    assert "won't run that one" in out.getvalue()
    assist_cli._choose("2\n", [copy_only, runnable])
    assert ran == [runnable]


def test_a_run_prints_what_was_found(out, monkeypatch):
    from athena.core import cli_assist
    from athena.core.findings import Finding

    found = Finding("a", "output", "misc", "Strings", "Output:\nthe output")
    monkeypatch.setattr(cli_assist, "run_suggestion", lambda item, stop: iter([found]))
    assist_cli._run(idea(runs=("a recipe",), run_file="/tmp/a.bin"))
    assert "the output" in out.getvalue()


def test_a_long_script_is_shortened_until_you_ask_for_it(out):
    long = Suggestion("assist", "A script", COPY, "\n".join(f"line{n}" for n in range(40)), "Why.")
    assist_cli._print(Command("1", 0, "/tmp", "file a.bin"), [long], True)
    assert "line30" not in out.getvalue() and "Type s1" in out.getvalue()
    assist_cli._choose("s1\n", [long])
    assert "line30" in out.getvalue()


def test_piped_output_keeps_the_whole_script(out):
    long = Suggestion("assist", "A script", COPY, "\n".join(f"line{n}" for n in range(40)), "Why.")
    assist_cli._print(Command("1", 0, "/tmp", "file a.bin"), [long], False)
    assert "line30" in out.getvalue()


def test_flags_are_explained_under_a_command_and_only_once(out):
    item = Suggestion("assist", "Extract", COPY, "binwalk -e a.png", "Why.")
    explained = set()
    assist_cli._print(Command("1", 0, "/tmp", "binwalk a.png"), [item], True, explained)
    assert out.getvalue().count("-e extract the file types it knows") == 1
    assist_cli._print(Command("1", 0, "/tmp", "binwalk b.png"), [item], True, explained)
    assert out.getvalue().count("-e extract the file types it knows") == 1


def test_flag_notes_can_be_left_out(out):
    item = Suggestion("assist", "Extract", COPY, "binwalk -e a.png", "Why.")
    assist_cli._print(Command("1", 0, "/tmp", "binwalk a.png"), [item], True, None)
    assert "extract the file types" not in out.getvalue()


def test_a_parts_ideas_can_be_turned_off_from_the_command_line():
    from typer.testing import CliRunner

    from athena.cli import build_app
    from athena.core import cli_assist
    from athena.core.registry import discover

    app, runner = build_app(discover()), CliRunner()
    listed = runner.invoke(app, ["assist", "ideas"]).stdout
    assert "ctf: off" in listed and "linux: on" in listed and "ctf-hint: on" in listed
    assert "ctf ideas are on" in runner.invoke(app, ["assist", "ideas", "ctf", "on"]).stdout
    assert "ctf: on" in runner.invoke(app, ["assist", "ideas"]).stdout
    assert "ctf ideas are off" in runner.invoke(app, ["assist", "ideas", "ctf", "off"]).stdout
    assert cli_assist.ideas_off() == {"ctf"}
    assert "ctf: off" in runner.invoke(app, ["assist", "ideas"]).stdout
    assert runner.invoke(app, ["assist", "ideas", "ctf", "maybe"]).exit_code == 1
    assert runner.invoke(app, ["assist", "ideas", "nopart", "off"]).exit_code == 1
    runner.invoke(app, ["assist", "ideas", "ctf", "on"])
    assert cli_assist.ideas_off() == set()


def test_e_and_a_number_explains_every_flag_with_its_source(out, monkeypatch):
    from athena.domains.shell import command_help, commands

    manual = "OPTIONS\n       -Z     Zap the frobs.\n"
    monkeypatch.setattr(commands.explain, "__defaults__", (lambda name: manual,))
    item = Suggestion("assist", "Look", COPY, "tar -x -Z -q a.tar", "Why.")
    assist_cli._choose("e1", [item])
    text = out.getvalue()
    assert "tar -x  extract the contents   (from Athena's notes)" in text
    assert "tar -Z  zap the frobs   (from its manual page)" in text
    assert "tar -q  Athena doesn't know this one. Try: man tar" in text
    assert command_help.explain_all("ls") == []
    assist_cli._choose("e1", [Suggestion("assist", "x", COPY, "ls", "Why.")])
    assert "no flags to explain" in out.getvalue()
