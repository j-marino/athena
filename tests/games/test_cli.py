"""The games commands, for people and for scripts."""

import json
import os
import stat

import pytest
from typer.testing import CliRunner

from athena.contract import EXIT_MISSING_CAPABILITY, EXIT_USAGE, SCHEMA
from athena.core import sandbox, settings
from athena.tools.games import cli, lab, levels, netlab, progress, report
from athena.tools.games.cli import app

runner = CliRunner()
LEVEL_ID = "git/wrong-branch"
needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")


def run(*arguments, **options):
    return runner.invoke(app, list(arguments), **options)


def as_report(result):
    data = json.loads(result.stdout)
    assert data["schema"] == SCHEMA and data["command"]["tool"] == "games"
    return data


def test_with_no_command_it_shows_subjects_and_what_is_next():
    done = run()
    assert done.exit_code == 0
    assert "git  0 of" in done.stdout and "Next: athena games play" in done.stdout


def test_list_marks_solved_levels():
    progress.mark_solved(LEVEL_ID, 1, 0)
    assert f"[x] {LEVEL_ID}" in run("list", "git").stdout


def test_list_json_has_one_finding_per_level():
    data = as_report(run("list", "git", "--json"))
    rules = {finding["rule"] for finding in data["findings"]}
    assert f"games.{LEVEL_ID.replace('/', '.')}" in rules
    assert len(rules) == len(levels.in_subject("git"))
    assert all(finding["severity"] == "info" for finding in data["findings"])


def test_a_missing_program_shows_as_a_skipped_check(monkeypatch):
    monkeypatch.setattr(sandbox, "available", lambda: True)
    monkeypatch.setattr(levels, "missing_programs", lambda _level: ["nothing-like-this"])
    data = as_report(run("list", "git", "--json"))
    assert data["checks"] and data["checks"][0]["status"] == "skipped"
    assert {check["reason"] for check in data["checks"]} == {report.NEEDS_PROGRAM}


def test_json_on_failure_is_still_json():
    done = run("show", "git/no-such-level", "--json")
    assert done.exit_code == 1
    data = as_report(done)
    assert data["status"] == "error" and "no level" in data["errors"][0]


@pytest.mark.parametrize(
    "command",
    [("check", LEVEL_ID), ("reset", LEVEL_ID), ("clean",)],
)
def test_no_bubblewrap_gives_exit_code_5_and_valid_json(monkeypatch, command):
    monkeypatch.setattr(sandbox, "available", lambda: False)
    done = run(*command, "--json")
    assert done.exit_code == EXIT_MISSING_CAPABILITY
    assert "bubblewrap" in as_report(done)["errors"][0]


def test_play_with_no_bubblewrap_gives_exit_code_5(monkeypatch):
    monkeypatch.setattr(sandbox, "available", lambda: False)
    assert run("play", LEVEL_ID).exit_code == EXIT_MISSING_CAPABILITY


def test_play_with_a_missing_program_gives_exit_code_5(monkeypatch):
    monkeypatch.setattr(levels, "missing_programs", lambda _level: ["nothing-like-this"])
    monkeypatch.setattr(sandbox, "available", lambda: True)
    assert run("play", LEVEL_ID).exit_code == EXIT_MISSING_CAPABILITY


def test_hint_json_gives_only_the_hint_asked_for():
    level = levels.get(LEVEL_ID)
    data = as_report(run("hint", LEVEL_ID, "--step", "1", "--json"))
    detail = data["findings"][0]["detail"]
    assert level.hints[0] in detail and level.hints[1] not in detail
    assert level.solutions[0]["run"][0] not in detail


def test_only_solution_gives_the_solution():
    level = levels.get(LEVEL_ID)
    command = level.solutions[0]["run"][0]
    assert command in as_report(run("solution", LEVEL_ID, "--json"))["findings"][0]["detail"]
    assert command not in run("show", LEVEL_ID, "--json").stdout
    assert command not in run("list", "git", "--json").stdout


def test_a_bad_hint_number_is_a_usage_error():
    assert run("hint", LEVEL_ID, "--step", "99").exit_code == EXIT_USAGE


@needs_sandbox
def test_check_json_reports_each_condition_and_any_near_miss():
    level = levels.get(LEVEL_ID)
    assert run("check", LEVEL_ID, "--json").exit_code == 1  # Not started.
    lab.build(level)
    lab.run_commands(level, ["git branch feature/login"])
    done = run("check", LEVEL_ID, "--json")
    assert done.exit_code == 1
    data = as_report(done)
    assert data["status"] == "partial"
    assert len(data["checks"]) == len(level.checks)
    assert {check["status"] for check in data["checks"]} == {"ran"}
    assert {check["reason"] for check in data["checks"]} == {"passing", "failing"}
    assert "main still has the login commit" in data["findings"][0]["detail"]
    lab.run_commands(level, ["git reset --hard HEAD~1"])
    done = run("check", LEVEL_ID, "--json")
    assert done.exit_code == 0 and as_report(done)["status"] == "ok"
    assert progress.is_solved(LEVEL_ID)


@needs_sandbox
def test_clean_deletes_every_run_and_leaves_progress():
    level = levels.get(LEVEL_ID)
    lab.build(level)
    progress.mark_solved("git/first-commit", 1, 0)
    assert "Deleted 1" in run("clean").stdout
    assert not lab.run_dir(level).exists()
    assert progress.is_solved("git/first-commit")


def test_forget_asks_first():
    progress.mark_solved(LEVEL_ID, 1, 0)
    # Not a terminal here, so it won't go ahead without being told to.
    assert run("forget", "git").exit_code == EXIT_USAGE
    assert progress.is_solved(LEVEL_ID)


def test_forget_needs_to_know_what_to_clear():
    assert run("forget").exit_code == EXIT_USAGE
    assert run("forget", "git", "--all").exit_code == EXIT_USAGE


def test_forget_clears_only_the_subject_it_was_told(monkeypatch):
    progress.mark_solved(LEVEL_ID, 1, 0)
    progress.mark_solved("linux/other", 1, 0)
    assert run("forget", "git", "--yes").exit_code == 0
    assert not progress.is_solved(LEVEL_ID) and progress.is_solved("linux/other")


def test_forget_all_after_saying_yes_at_the_prompt(monkeypatch):
    progress.mark_solved(LEVEL_ID, 1, 0)
    monkeypatch.setattr(cli, "_can_ask", lambda: True)
    monkeypatch.setattr(cli.typer, "confirm", lambda *_a, **_k: False)
    assert "Nothing was changed" in run("forget", "--all").stdout
    assert progress.is_solved(LEVEL_ID)


def test_new_writes_a_level_that_loads_and_never_overwrites():
    done = run("new", "mine/first")
    assert done.exit_code == 0
    file = levels.user_dir() / "mine" / "first.toml"
    original = file.read_text()
    assert levels.load_file(file, yours=True).id == "mine/first"
    file.write_text(original + "# My own edit\n")
    assert run("new", "mine/first").exit_code == 1
    assert file.read_text().endswith("# My own edit\n")


@needs_sandbox
def test_a_new_level_is_a_working_example():
    run("new", "mine/first")
    file = levels.user_dir() / "mine" / "first.toml"
    done = run("verify", str(file))
    assert done.exit_code == 0, done.stdout


@pytest.mark.parametrize("bad", ["first", "../x/y", "a/b/c", "Mine/first", "a/$(id)"])
def test_new_refuses_bad_names(bad):
    assert run("new", bad).exit_code == EXIT_USAGE
    assert not levels.user_dir().exists() or not any(levels.user_dir().iterdir())


def test_needs_says_what_is_missing_and_how_to_get_it(monkeypatch):
    real = levels.missing_programs
    monkeypatch.setattr(
        levels,
        "missing_programs",
        lambda level: ["git"] if level.subject == "git" else real(level),
    )
    text = run("needs", "git").stdout
    assert "missing git" in text and "sudo dnf install git" in text


def test_detail_saves_the_setting():
    assert "full" in run("detail").stdout
    assert run("detail", "goal").exit_code == 0
    assert settings.get("games_detail") == "goal"
    assert run("detail", "neither").exit_code == EXIT_USAGE


@needs_sandbox
def test_old_unsolved_runs_are_removed_when_games_start():
    old = levels.get(LEVEL_ID)
    recent = levels.get("git/first-commit")
    lab.build(old)
    lab.build(recent)
    os.utime(lab.run_dir(old) / "played", (1000, 1000))
    run("list", "git")
    assert not lab.run_dir(old).exists() and lab.run_dir(recent).exists()


@needs_sandbox
def test_an_old_run_you_chose_to_keep_after_solving_it_stays():
    level = levels.get(LEVEL_ID)
    lab.build(level)
    progress.mark_solved(LEVEL_ID, 1, 0)
    os.utime(lab.run_dir(level) / "played", (1000, 1000))
    assert lab.remove_stale() == 0
    assert lab.run_dir(level).exists()


@needs_sandbox
def test_stale_removal_never_follows_a_link(tmp_path):
    keep = tmp_path / "precious"
    keep.mkdir()
    (keep / "file.txt").write_text("mine")
    lab.runs_dir().mkdir(parents=True, exist_ok=True)
    os.symlink(keep, lab.runs_dir() / "git__planted")
    assert lab.clean_all() == (0, [])
    assert (keep / "file.txt").read_text() == "mine"


def test_netlab_levels_say_they_need_namespaces(monkeypatch):
    monkeypatch.setattr(netlab, "available", lambda: False)
    monkeypatch.setattr(sandbox, "available", lambda: True)
    level = next((item for item in levels.all_levels() if item.backend == "netlab"), None)
    if level is None:
        pytest.skip("no netlab levels yet")
    done = run("play", level.id)
    assert done.exit_code == EXIT_MISSING_CAPABILITY


def test_the_progress_file_stays_private():
    progress.mark_solved(LEVEL_ID, 1, 0)
    mode = stat.S_IMODE(progress.progress_file().stat().st_mode)
    assert mode == 0o600
