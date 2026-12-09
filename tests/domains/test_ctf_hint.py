"""CTF ideas start off. A folder that looks like a challenge gets one tip on turning them on."""

import builtins
import io
import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.core import cli_assist, settings
from athena.core.terminal import Command
from athena.domains.ctf import assist


def tips(folder, session=None, text="ls"):
    return cli_assist.folder_hints(Command("1", 0, str(folder), text), session)


@pytest.fixture
def tmp_path(tmp_path_factory):
    """pytest names each test's folder after the test, and words like "challenge" would count."""
    return tmp_path_factory.mktemp("place")


@pytest.fixture
def challenge(tmp_path):
    folder = tmp_path / "work" / "warmup"
    folder.mkdir(parents=True)
    (folder / "flag.txt").write_text("not read")
    return folder


def test_ctf_ideas_start_off_and_linux_ideas_on():
    assert cli_assist.ideas_off() == {"ctf"}
    assert "ctf" not in cli_assist.active_parts() and "linux" in cli_assist.active_parts()
    assert cli_assist.suggest(Command("1", 0, "/tmp", "curl http://c.test/")) == []


@pytest.mark.parametrize(
    "name",
    [
        "flag.txt",
        "flag",
        "flag2.png",
        "capture.pcap",
        "dump.PCAPNG",
        "chall.elf",
        "pwn-100",
        "rev",
        "picoCTF-2026",
        "my_challenge",
        "Forensics",
        "writeups",
        "htb_box",
    ],
)
def test_names_that_look_like_a_challenge(name):
    assert assist.challenge_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "prev",
        "rev-parse",
        "reverse.txt",
        "review",
        "flags.py",
        "flagship",
        "red",
        "src",
        "README.md",
        "notes",
        "Documents",
        "cryptography-notes",
    ],
)
def test_ordinary_names_do_not(name):
    assert not assist.challenge_name(name)


def test_the_folder_or_a_folder_above_it_can_say_so(tmp_path):
    inside = tmp_path / "ctf" / "2026" / "day1"
    inside.mkdir(parents=True)
    assert "ctf" in assist.folder_hint(inside)
    plain = tmp_path / "projects" / "website"
    plain.mkdir(parents=True)
    (plain / "index.html").write_text("")
    assert assist.folder_hint(plain) == ""


def test_your_home_folder_and_above_are_not_read_as_names(tmp_path, monkeypatch):
    home = tmp_path / "ctf"
    (home / "music").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    assert assist.folder_hint(home / "music") == ""


def test_a_challenge_folder_gets_one_tip_with_the_command(challenge):
    [tip] = tips(challenge)
    assert tip.payload == "athena assist ideas ctf on"
    assert "flag.txt" in tip.preview and "athena assist ideas ctf-hint off" in tip.preview
    assert tip.action == "copy" and not tip.runs


def test_the_tip_is_given_once_per_folder(challenge, tmp_path):
    session = cli_assist.Session()
    assert len(tips(challenge, session)) == 1
    assert tips(challenge, session) == []
    assert tips(challenge, session, "cat flag.txt") == []
    other = tmp_path / "other-chall"
    other.mkdir()
    assert len(tips(other, session)) == 1
    # A new assistant is a new session, so it may say so once more.
    assert len(tips(challenge, cli_assist.Session())) == 1


def test_an_ordinary_folder_gets_no_tip(tmp_path):
    (tmp_path / "plain").mkdir()
    assert tips(tmp_path / "plain") == []


def test_no_tip_once_ctf_ideas_are_on(challenge):
    cli_assist.set_ideas("ctf", True)
    assert tips(challenge) == []


def test_the_tip_has_its_own_switch(challenge):
    cli_assist.set_hint("ctf", False)
    assert settings.get(cli_assist.HINTS_OFF_SETTING) == ["ctf"]
    assert tips(challenge) == []
    cli_assist.set_hint("ctf", True)
    assert len(tips(challenge)) == 1


def test_the_switch_from_the_command_line(challenge):
    from athena.cli import build_app
    from athena.core.registry import discover

    app, runner = build_app(discover()), CliRunner()
    assert "ctf-hint: on" in runner.invoke(app, ["assist", "ideas"]).stdout
    result = runner.invoke(app, ["assist", "ideas", "ctf-hint", "off"])
    assert result.exit_code == 0 and "ctf-hint tip is off" in result.stdout
    assert "ctf-hint: off" in runner.invoke(app, ["assist", "ideas"]).stdout
    assert cli_assist.ideas_off() == {"ctf"}
    assert tips(challenge) == []
    assert runner.invoke(app, ["assist", "ideas", "linux-hint", "off"]).exit_code == 1


def test_no_file_is_opened_or_looked_at(challenge, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("A file was opened.")

    assist._names()  # Athena's own word list is read once, before this.
    monkeypatch.setattr(builtins, "open", refuse)
    monkeypatch.setattr(io, "open", refuse)
    monkeypatch.setattr(os, "open", refuse)
    monkeypatch.setattr(os, "stat", refuse)
    monkeypatch.setattr(Path, "open", refuse)
    monkeypatch.setattr(Path, "read_bytes", refuse)
    monkeypatch.setattr(Path, "is_file", refuse)
    monkeypatch.setattr(settings, "load", lambda: {})
    assert "flag.txt" in assist.folder_hint(challenge)
    assert len(tips(challenge)) == 1


def test_a_huge_folder_is_only_partly_read(challenge, monkeypatch):
    monkeypatch.setattr(assist, "MAX_NAMES", 0)
    assert assist.folder_hint(challenge) == ""


def test_the_tip_does_not_take_an_ideas_place(challenge, monkeypatch):
    cli_assist.set_ideas("linux", True)
    session = cli_assist.Session()
    command = Command("1", 1, str(challenge), "systemctl start nginx")
    ideas = cli_assist.suggest(command, session)
    assert ideas and all("Tip" not in idea.title for idea in ideas)
    assert len(cli_assist.folder_hints(command, session)) == 1


def test_the_cli_assistant_prints_the_tip_without_a_number(challenge, monkeypatch):
    from rich.console import Console

    from athena import assist_cli

    buffer = io.StringIO()
    monkeypatch.setattr(assist_cli, "console", Console(file=buffer, width=120))
    command = Command("1", 0, str(challenge), "ls")
    assist_cli._print(command, [], True, None, tips(challenge))
    text = buffer.getvalue()
    assert "Tip: CTF ideas could help here" in text
    assert "athena assist ideas ctf on" in text and "1." not in text


# ---- a choice made on purpose is kept


def write_settings(data):
    file = settings.settings_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(data))


def test_turning_ctf_on_is_kept():
    write_settings({cli_assist.OFF_SETTING: [], cli_assist.ON_SETTING: ["ctf"]})
    assert cli_assist.ideas_off() == set()


def test_turning_ctf_off_is_kept():
    write_settings({cli_assist.OFF_SETTING: ["ctf"], cli_assist.ON_SETTING: []})
    assert cli_assist.ideas_off() == {"ctf"}


def test_other_settings_alone_still_get_the_new_default():
    write_settings({"theme": "dark"})
    assert cli_assist.ideas_off() == {"ctf"}


def test_a_switch_saved_before_ctf_started_off_keeps_ctf_on():
    """Back then only the off list was saved, so ctf missing from it meant ctf was on."""
    write_settings({cli_assist.OFF_SETTING: []})
    assert cli_assist.ideas_off() == set()
    write_settings({cli_assist.OFF_SETTING: ["linux"]})
    assert cli_assist.ideas_off() == {"linux"}
    # Changing another part writes both lists, and CTF stays on.
    cli_assist.set_ideas("linux", True)
    assert cli_assist.ideas_off() == set()
    assert settings.get(cli_assist.ON_SETTING) == ["ctf", "linux"]
