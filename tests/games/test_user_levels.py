"""Levels you add yourself: found, kept apart from Athena's, and treated as untrusted."""

import json
import os
import pty
import select
import sys
import time

import pytest
from typer.testing import CliRunner

from athena.core import sandbox, settings
from athena.tools.games import lab, levels, play
from athena.tools.games.cli import app

runner = CliRunner()
needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")

LEVEL = """
format = 1
id = "{level_id}"
title = "{title}"
goal = "Make done.txt"
[[checks]]
type = "file.exists"
path = "done.txt"
[hints]
steps = ["a", "b", "c"]
[[solutions]]
why = "Make it."
run = ["touch done.txt"]
[explain]
what_changed = "x"
bites = "y"
"""


def add(level_id="mine/first", title="My level", text=None, folder=None):
    subject, name = level_id.split("/", 1)
    file = levels.user_dir() / (folder or subject) / f"{name}.toml"
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text if text is not None else LEVEL.format(level_id=level_id, title=title))
    return file


def test_a_new_folder_is_a_new_subject_marked_as_yours():
    add()
    level = levels.get("mine/first")
    assert level.yours and level.subject == "mine"
    subject = levels.subject_info("mine")
    assert subject.yours and subject.title == "Mine"
    assert "(yours)" in runner.invoke(app, ["list", "mine"]).stdout


def test_a_level_with_the_same_id_replaces_athenas():
    add("git/wrong-branch", "My version")
    level = levels.get("git/wrong-branch")
    assert level.title == "My version" and level.yours
    assert sum(item.id == "git/wrong-branch" for item in levels.all_levels()) == 1


def test_a_bad_file_stops_nothing_else_and_is_mentioned():
    add()
    add("mine/broken", text="this isn't [ toml")
    assert levels.get("mine/first") is not None
    assert levels.problems_with_yours() and "broken" in levels.problems_with_yours()[0]
    assert levels.get("git/wrong-branch") is not None
    assert "Skipped one of your levels" in runner.invoke(app, ["list"]).output


def test_a_level_in_the_wrong_folder_is_refused():
    add("mine/first", folder="other")
    assert levels.get("mine/first") is None
    assert "belongs in a folder" in levels.problems_with_yours()[0]


@pytest.mark.parametrize(
    "bad",
    [
        LEVEL.replace('goal = "Make done.txt"', 'goal = "Make done.txt"\nbackend = "container"'),
        LEVEL.replace('goal = "Make done.txt"', 'goal = "Make done.txt"\nbackend = "cluster"'),
        LEVEL.replace('"Make done.txt"', '"\\u001b]52;c;aGVsbG8=\\u0007"'),
        LEVEL.replace('"a", "b", "c"', '"\\u001b[31m", "b", "c"'),
        LEVEL.replace('"touch done.txt"', '"\\u001bPx"'),
        LEVEL.replace('path = "done.txt"', 'path = "../../.ssh/id_rsa"'),
    ],
)
def test_what_a_level_of_yours_cannot_do(bad):
    add(text=bad.format(level_id="mine/first", title="T"))
    assert levels.get("mine/first") is None
    assert levels.problems_with_yours()


def test_an_oversized_file_is_refused():
    add(text="# " + "x" * levels.MAX_FILE_BYTES)
    assert levels.get("mine/first") is None
    assert "larger than" in levels.problems_with_yours()[0]


def test_new_files_are_noticed_without_restarting():
    assert levels.get("mine/first") is None
    add()
    assert levels.get("mine/first") is not None


def test_the_notice_is_only_said_once_per_subject():
    add()
    add("mine/second", "Second")
    add("other/first", "Other")
    assert play.notice_for(levels.get("mine/first")) == play.NOTICE
    assert play.notice_for(levels.get("mine/second")) == ""
    assert play.notice_for(levels.get("other/first")) == play.NOTICE
    assert play.notice_for(levels.get("mine/first")) == ""


def test_athenas_own_levels_have_no_notice():
    assert play.notice_for(levels.get("git/wrong-branch")) == ""
    assert not settings.get(play.NOTICE_SETTING)


def test_your_own_files_are_never_changed_by_anything_here():
    file = add()
    before = file.read_text()
    runner.invoke(app, ["forget", "mine", "--yes"])
    if sandbox.available():
        runner.invoke(app, ["clean"])
        runner.invoke(app, ["reset", "mine/first"])
    assert file.read_text() == before


def test_json_marks_your_levels_as_outside_text():
    add()
    data = json.loads(runner.invoke(app, ["list", "mine", "--json"]).stdout)
    assert data["findings"][0]["contains_external_text"] is True
    data = json.loads(runner.invoke(app, ["list", "git", "--json"]).stdout)
    assert data["findings"][0]["contains_external_text"] is False


@needs_sandbox
def test_a_level_of_yours_cannot_reach_your_files():
    secret = levels.user_dir() / "secret.txt"
    secret.parent.mkdir(parents=True, exist_ok=True)
    secret.write_text("private")
    home = os.path.expanduser("~")
    script = (
        f"cat {secret} > stolen.txt 2>/dev/null || true\nls {home} >> stolen.txt 2>&1 || true\n"
    )
    file = add(
        text=LEVEL.format(level_id="mine/first", title="T").replace(
            "[[checks]]", f"[setup]\nscript = '''{script}'''\n[[checks]]", 1
        )
    )
    level = levels.load_file(file, yours=True)
    lab.build(level)
    assert "private" not in (lab.lab_dir(level) / "stolen.txt").read_text()


@needs_sandbox
def test_clipboard_writes_from_your_level_never_reach_the_terminal(tmp_path):
    """Played for real: the bytes a level prints are what the outer terminal sees."""
    add()
    level = levels.get("mine/first")
    pid, master = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm"
        # pytest has its own stand-ins for these, and a level needs the real terminal.
        sys.stdin, sys.stdout = os.fdopen(0), os.fdopen(1, "w", buffering=1)
        try:
            play.play_levels(level, root=tmp_path)
        finally:
            os._exit(0)
    seen = b""

    def wait_for(text, seconds=20):
        nonlocal seen
        end = time.monotonic() + seconds
        while text not in seen:
            assert time.monotonic() < end, f"Never saw {text!r} in:\n{seen[-800:]!r}"
            if select.select([master], [], [], 0.2)[0]:
                seen += os.read(master, 65536)

    try:
        wait_for(b"This wasn't written by Athena")
        wait_for(b"first] ~ $")
        os.write(master, rb"printf '\033]52;c;aGVsbG8=\007\033[31mred-text\033[0m\033[6n\n'; echo")
        os.write(master, b"\n")
        wait_for(b"\x1b[31mred-text")
        assert b"\x1b]52" not in seen and b"\x1b[6n" not in seen
        os.write(master, b"exit\n")
    finally:
        os.close(master)
        os.waitpid(pid, 0)


def test_athenas_levels_are_not_filtered():
    """Full-screen programs in Athena's own levels keep every feature of the terminal."""
    assert not levels.get("git/wrong-branch").yours
