import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from athena.core import root_guard

TREE = json.loads((Path(__file__).parent / "cli_tree.json").read_text())
# Text only, or the one command made for root (`_only_shows_text` in core/root_guard.py).
ALLOWED_COMMANDS = {"explain", "collect", "schema", "manual", "agent find"}


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)


def test_nothing_changes_for_a_normal_user(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert root_guard.refusal(["ctf", "analyze", "."]) is None
    assert root_guard.refusal([]) is None


@pytest.mark.parametrize("command", sorted(TREE))
def test_every_command_is_refused_as_root(as_root, command):
    """New commands are in this list once it's updated, so none can skip the check."""
    if command in ALLOWED_COMMANDS:
        return
    assert root_guard.refusal([*command.split(), "x"]) == root_guard.REFUSED


def test_the_tui_is_refused_as_root(as_root):
    assert root_guard.refusal([]) == root_guard.REFUSED


@pytest.mark.parametrize(
    "arguments",
    [["--help"], ["-h"], ["ctf", "--help"], ["ctf", "analyze", ".", "-h"], ["explain"]]
    + [["explain", "rsa"], ["explain", "--help"]],
)
def test_help_and_lessons_still_work_as_root(as_root, arguments):
    assert root_guard.refusal(arguments) is None


@pytest.mark.parametrize(
    "arguments",
    [
        ["ctf", "analyze", ".", "--flag-prefix", "--help"],
        ["ctf", "analyze", "--recursive", ".", "--help"],
        ["ctf", "analyze", "--help", "."],
        ["explain", "--anything"],
    ],
)
def test_something_that_only_looks_like_help_is_refused(as_root, arguments):
    assert root_guard.refusal(arguments) == root_guard.REFUSED


def test_the_override_only_counts_first(as_root):
    assert root_guard.refusal(["ctf", "analyze", ".", "--allow-root"]) == root_guard.REFUSED


@pytest.mark.parametrize("arguments", [[], ["ctf", "analyze", "."], ["steg", "analyze", "."]])
def test_reading_files_as_root_needs_the_sandbox(as_root, arguments):
    full = [root_guard.ALLOW_FLAG, *arguments]
    assert root_guard.refusal(full, lambda: False) == root_guard.NEEDS_SANDBOX
    assert root_guard.refusal(full, lambda: True) is None


def test_commands_that_read_no_files_do_not_need_the_sandbox(as_root):
    arguments = [root_guard.ALLOW_FLAG, "decode", "auto", "aGk="]
    assert root_guard.refusal(arguments, lambda: pytest.fail("It checked")) is None


def run_as_fake_root(*arguments):
    code = (
        "import os, sys; os.geteuid = lambda: 0; from athena.cli import app; "
        f"sys.argv = ['athena', *{list(arguments)!r}]; app()"
    )
    return subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={**os.environ, "COLUMNS": "200"},
        timeout=60,
    )


def test_the_real_command_stops_before_doing_anything(tmp_path):
    (tmp_path / "a.txt").write_text("flag{must_not_be_read}")
    done = run_as_fake_root("ctf", "analyze", str(tmp_path))
    assert done.returncode == 1
    assert "won't run as root" in done.stderr and "must_not_be_read" not in done.stdout


def test_json_callers_still_get_json():
    done = run_as_fake_root("ctf", "analyze", ".", "--json")
    assert json.loads(done.stdout)["status"] == "error"


def test_the_override_reaches_the_command():
    done = run_as_fake_root(root_guard.ALLOW_FLAG, "decode", "auto", "aGVsbG8gd29ybGQ=")
    assert done.returncode == 0 and "hello world" in done.stdout


def test_a_lesson_works_as_root():
    done = run_as_fake_root("explain", "boot-phases")
    assert done.returncode == 0 and "boot" in done.stdout
