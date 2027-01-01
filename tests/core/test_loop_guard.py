"""The loop guard: it speaks up only when nothing has changed, and never gets in the way."""

import io
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from athena.core import agent_cli, loop_guard


def _git(folder, *args):
    who = ("-c", "user.name=t", "-c", "user.email=t@example.org")
    subprocess.run(["git", *who, *args], cwd=folder, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "repo"
    folder.mkdir()
    _git(folder, "init", "-q")
    (folder / "a.py").write_text("one\n")
    _git(folder, "add", ".")
    _git(folder, "commit", "-qm", "a")
    return folder


def _event(kind, folder, said="1 failed in 0.31s", command="pytest a", who="one"):
    event = {"hook_event_name": kind, "tool_name": "Bash", "session_id": who, "cwd": str(folder)}
    event |= {"tool_input": {"command": command}}
    if kind == "PostToolUseFailure":
        event["error"] = said
    elif kind == "PostToolUse":
        event["tool_response"] = {"stdout": said, "stderr": ""}
    return loop_guard.run(json.dumps(event))


def _fail(folder, times=2, **words):
    for number in range(times):
        _event("PostToolUseFailure", folder, f"1 failed in 0.{number}1s", **words)


def test_a_repeat_with_nothing_changed_is_noticed_once(repo):
    _fail(repo, 1)
    assert _event("PreToolUse", repo) == ""
    _fail(repo, 1)
    said = json.loads(_event("PreToolUse", repo))["hookSpecificOutput"]
    assert said["hookEventName"] == "PreToolUse" and "failed 2 times" in said["additionalContext"]
    assert "permissionDecision" not in said  # It never blocks or approves.
    assert _event("PreToolUse", repo) == ""


def test_another_agent_is_told_it_was_not_their_failure(repo):
    _fail(repo)
    assert "for another agent" in _event("PreToolUse", repo, who="two")


@pytest.mark.parametrize("change", ["edit", "new", "commit", "edit twice"])
def test_any_change_to_the_files_means_silence(repo, change):
    if change == "edit twice":
        (repo / "a.py").write_text("two\n")
    _fail(repo)
    (repo / ("b.py" if change == "new" else "a.py")).write_text("three!\n")
    if change == "commit":
        _git(repo, "commit", "-qam", "b")
    assert _event("PreToolUse", repo) == ""


def test_other_output_or_another_command_is_not_a_repeat(repo):
    _fail(repo, 1)
    _event("PostToolUseFailure", repo, "2 failed")
    assert _event("PreToolUse", repo) == ""
    assert _event("PreToolUse", repo, command="pytest b") == ""


def test_a_success_clears_it(repo):
    _fail(repo)
    _event("PostToolUse", repo, "1 passed")
    assert _event("PreToolUse", repo) == ""


def test_asking_again_and_again_is_noticed(repo):
    said = [_event("PostToolUse", repo, "pending", command="gh run view") for _ in range(4)]
    assert said[0] == said[1] == said[3] == ""
    assert "run this 3 times" in said[2]


def test_a_worktree_is_judged_by_its_own_files(repo, tmp_path):
    other = tmp_path / "other"
    _git(repo, "worktree", "add", "-q", str(other))
    _fail(other)
    (repo / "a.py").write_text("changed in the main folder\n")
    assert "failed 2 times" in _event("PreToolUse", other)
    _fail(other)
    (other / "a.py").write_text("changed here\n")
    assert _event("PreToolUse", other, who="three") == ""


def test_without_git_it_claims_nothing(tmp_path):
    _fail(tmp_path, 3)
    assert _event("PreToolUse", tmp_path) == ""


def test_no_command_or_output_is_kept(repo):
    _fail(repo, command="login --password hunter2")
    _event("PostToolUseFailure", repo, "the secret is swordfish")
    (file,) = (loop_guard.settings.state_dir() / "loops").iterdir()
    assert file.stat().st_mode & 0o777 == 0o600
    assert not {"hunter2", "swordfish", "login"} & set(file.read_text().replace('"', " ").split())
    assert "hunter2" not in file.read_text() and "swordfish" not in file.read_text()


@pytest.mark.parametrize(
    "text", ["", "no", "[]", "{}", '{"tool_name": "Bash", "tool_input": []}', "[" * 9000]
)
def test_an_event_it_cannot_read_changes_nothing(text, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))
    assert agent_cli.run_agent(["hook"]) == 0
    assert capsys.readouterr() == ("", "")


def test_a_damaged_file_is_started_again(repo):
    _fail(repo)
    (file,) = (loop_guard.settings.state_dir() / "loops").iterdir()
    file.write_text("{oops")
    assert _event("PreToolUse", repo) == ""
    _fail(repo)
    assert "failed 2 times" in _event("PreToolUse", repo)


def test_agents_at_once_lose_no_count(repo):
    with ThreadPoolExecutor(8) as agents:
        list(agents.map(lambda n: _fail(repo, 1, who=str(n)), range(8)))
    assert "failed 8 times" in _event("PreToolUse", repo, who="new")


def test_the_setup_is_only_printed(capsys):
    assert agent_cli.run_agent(["hook", "--setup"]) == 0
    text = capsys.readouterr().out
    hooks = json.loads(text[text.index("{") :])["hooks"]
    assert set(hooks) == {"PreToolUse", "PostToolUse", "PostToolUseFailure"}
