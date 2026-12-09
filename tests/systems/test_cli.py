"""The commands: what they print, what they keep to themselves, and their exit codes."""

import json

import pytest
from typer.testing import CliRunner

from athena.core import ask, flag_notes, learning, parts
from athena.tools.systems import checking, progress, workspace
from athena.tools.systems.cli import app

runner = CliRunner()
needs_rust = pytest.mark.skipif(not checking.can_build(), reason="needs bubblewrap and Rust")


def test_list_follows_the_book():
    result = runner.invoke(app, ["list", "rust"])
    assert result.exit_code == 0
    assert result.stdout.index("Getting Started") < result.stdout.index("Ownership")
    assert "rust/moved-string" in result.stdout


def test_list_as_json_is_a_report():
    data = json.loads(runner.invoke(app, ["list", "rust", "--json"]).stdout)
    assert data["command"]["tool"] == "systems"
    assert any(item["subject"] == "rust/moved-string" for item in data["findings"])


def test_a_level_that_does_not_exist_says_so():
    result = runner.invoke(app, ["show", "rust/nope"])
    assert result.exit_code != 0


def test_a_picture_prints_every_step_when_not_a_terminal():
    result = runner.invoke(app, ["picture", "rust/moved-string"])
    assert result.exit_code == 0
    assert "Step 3 of 3" in result.stdout and "STACK" in result.stdout


def test_hints_and_solutions_only_appear_when_asked_for():
    shown = runner.invoke(app, ["show", "rust/moved-string"]).stdout
    assert "let length" not in shown
    assert "let length" in runner.invoke(app, ["solution", "rust/moved-string"]).stdout
    one = runner.invoke(app, ["hint", "rust/moved-string"]).stdout
    assert "Hint 1 of" in one and "Hint 2 of" not in one


def test_a_compiler_error_can_be_looked_up():
    assert "moved" in runner.invoke(app, ["error", "e0382"]).stdout
    assert runner.invoke(app, ["error", "E9999"]).exit_code != 0


def test_needs_installs_nothing_and_says_what_is_there():
    result = runner.invoke(app, ["needs"])
    assert result.exit_code == 0 and "Rust:" in result.stdout


@needs_rust
def test_check_fails_then_passes_and_records_only_that():
    start = runner.invoke(app, ["check", "rust/first-fix"])
    assert start.exit_code == 1 and "E0425" in start.stdout
    assert not progress.is_solved("rust/first-fix")
    level_file = runner.invoke(app, ["start", "rust/first-fix"]).stdout.replace("\n", "").strip()
    with open(level_file) as file:
        text = file.read()
    with open(level_file, "w") as file:
        file.write(text.replace("minuts", "minutes"))
    done = runner.invoke(app, ["check", "rust/first-fix", "--json"])
    assert done.exit_code == 0 and json.loads(done.stdout)["findings"][0]["title"] == "Solved"
    record = progress.load()["rust/first-fix"]
    assert set(record) == {"solved", "revision"}, "progress holds no code"


@needs_rust
def test_reset_asks_first():
    runner.invoke(app, ["start", "rust/first-fix"])
    from athena.tools.systems import levels

    level = levels.get("rust/first-fix")
    assert runner.invoke(app, ["reset", level.id], input="n\n").exit_code == 0
    assert workspace.exists(level)
    assert runner.invoke(app, ["reset", level.id, "--yes"]).exit_code == 0
    assert not workspace.exists(level)


def test_the_part_is_found_and_its_lessons_and_questions_load():
    assert parts.installed().get("systems") is not None
    assert "rust-ownership" in learning.lessons()
    answer = ask.answer("what does a move do")
    assert answer.best is not None and answer.best.entry.id == "rust.move", answer


def test_lessons_named_by_questions_exist():
    file = parts.installed().get("systems").root / "questions.json"
    for question in json.loads(file.read_text())["questions"]:
        assert question["lesson"] in learning.lessons(), question["id"]


@pytest.mark.parametrize(
    "command, flag",
    [
        ("cargo test --no-run", "--no-run"),
        ("cargo clippy --all-targets", "--all-targets"),
        ("cargo fmt --check", "--check"),
        ("cargo build --release", "--release"),
        ("rustc --edition 2024 a.rs", "--edition"),
    ],
)
def test_flags_used_by_levels_are_explained(command, flag):
    assert flag in {note.flag for note in flag_notes.notes_for(command)}
