"""A team's board kept in a GitHub repository: no hub, racing changes, lost answers and refusals.

Every test uses local bare repositories as the "GitHub" and temporary homes for each machine, so
nothing here reaches the real network or a real person's settings.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from athena.core import board, crew, git_sync
from athena.domains.fleet import team
from athena.tools.team import fast, github, hub, remote

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@invalid"]
REQUEST = "a" * 32
JUNK = (
    "not json at all\n"
    "[1, 2]\n"
    '{"kind": "claim"}\n'
    '{"kind": "claim", "task": "t1", "ts": "soon"}\n'
    + "[" * 100_000
    + "\n"
    + "[" * 5000
    + "]" * 5000
    + "\n"
    + "x" * (board.MAX_LINE + 10)
    + "\n"
    # A wrong id is ignored, as a task added out of turn is.
    + '{"kind": "add", "task": "t9", "title": "never", "ts": 1}\n'
)
CHILD = """
import json, sys
from pathlib import Path
from athena.core import board
folder, who, kind, name = sys.argv[1:5]
try:
    task = board.open_board(Path(folder)).change(kind, name, who=who)
    print(json.dumps({"ok": task.id, "state": task.state, "who": task.who}))
except board.BoardError as exc:
    print(json.dumps({"no": str(exc)}))
"""


@pytest.fixture(autouse=True)
def nobody(monkeypatch):
    for name in ("CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "ATHENA_AGENT"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Everything Athena or Git could read or write is under tmp_path, never the real machine."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return tmp_path


def git(*args: str, cwd: Path | None = None) -> str:
    done = subprocess.run([*GIT, *args], cwd=cwd, check=True, capture_output=True, text=True)
    return done.stdout.strip()


def machine(sandbox: Path, number: int) -> dict[str, str]:
    """One person's machine: its own settings, data and state."""
    base = sandbox / f"machine{number}"
    return {
        "HOME": str(sandbox / f"home{number}"),
        "XDG_CONFIG_HOME": str(base / "config"),
        "XDG_DATA_HOME": str(base / "data"),
        "XDG_STATE_HOME": str(base / "state"),
    }


def switch(monkeypatch, sandbox: Path, number: int) -> None:
    for name, value in machine(sandbox, number).items():
        monkeypatch.setenv(name, value)


@pytest.fixture
def origin(sandbox):
    folder = sandbox / "origin.git"
    git("init", "-q", "--bare", str(folder))
    return folder


@pytest.fixture
def project(sandbox, origin, monkeypatch):
    """The person's own checkout, with an origin and nothing else."""
    switch(monkeypatch, sandbox, 0)
    folder = sandbox / "project"
    git("init", "-q", str(folder))
    git("commit", "-q", "--allow-empty", "-m", "first", cwd=folder)
    git("remote", "add", "origin", str(origin), cwd=folder)
    monkeypatch.chdir(folder)
    return folder


def clone(sandbox: Path, origin: Path, number: int, monkeypatch, config: int | None = None) -> Path:
    """Another person's own clone, joined to the board from a machine. By default that's their own
    machine; `config` joins several clones from one machine, which then share its private copy."""
    switch(monkeypatch, sandbox, number if config is None else config)
    folder = sandbox / f"clone{number}"
    git("clone", "-q", str(origin), str(folder))
    github.join(folder, github.origin(folder))
    return folder


def created(project: Path, monkeypatch, sandbox: Path) -> board.Board:
    """The board made from this project, and the project's view of it."""
    switch(monkeypatch, sandbox, 0)
    github.create(project, github.origin(project))
    return board.open_board(project)


def lines_on(origin: Path) -> list[str]:
    """The board's lines as GitHub has them. Missing means no board."""
    text = git("show", f"{github.BRANCH}:{github.FILE}", cwd=origin)
    return [line for line in text.splitlines() if line]


def events_on(origin: Path) -> list[dict]:
    return [json.loads(line) for line in lines_on(origin)]


def snapshot(folder: Path) -> dict[str, bytes]:
    """Every file under a folder, with its bytes, the .git folder included."""
    found = {}
    for root, _dirs, files in os.walk(folder):
        for name in files:
            path = Path(root, name)
            found[str(path.relative_to(folder))] = path.read_bytes()
    return found


def lose_push_answer(monkeypatch, land: bool, then_away: bool = False) -> None:
    """The next push runs, or doesn't, and then its answer is lost. After that GitHub is away if
    `then_away` is set, so the change can't be checked."""
    real = git_sync.run_git
    away = {"on": False}

    def run(repo_dir, args, **kwargs):
        if away["on"]:
            return subprocess.CompletedProcess(args, 128, "", "fatal: could not resolve host")
        if args and args[0] == "push":
            if land:
                real(repo_dir, args, **kwargs)
            away["on"] = then_away
            return subprocess.CompletedProcess(args, 124, "", "git took too long")
        return real(repo_dir, args, **kwargs)

    monkeypatch.setattr(git_sync, "run_git", run)


def refuse_every_push(monkeypatch) -> None:
    real = git_sync.run_git

    def run(repo_dir, args, **kwargs):
        if args and args[0] == "push":
            return subprocess.CompletedProcess(args, 1, "", "! [rejected] (non-fast-forward)\n")
        return real(repo_dir, args, **kwargs)

    monkeypatch.setattr(git_sync, "run_git", run)


def race(sandbox: Path, numbers: list[int], kind: str, name: str, config: int | None = None):
    """Start one process per clone at once, each on its own machine unless `config` says one
    machine for all. Returns what each one got, in order."""
    procs = []
    for number in numbers:
        own = machine(sandbox, number if config is None else config)
        argv = [
            sys.executable,
            "-c",
            CHILD,
            str(sandbox / f"clone{number}"),
            f"m{number}",
            kind,
            name,
        ]
        procs.append(subprocess.Popen(argv, env={**os.environ, **own}, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True))  # fmt: skip
    answers = []
    for proc in procs:
        out, err = proc.communicate(timeout=240)
        assert proc.returncode == 0, err
        answers.append(json.loads(out.strip().splitlines()[-1]))
    return answers


# ---- Which addresses are allowed


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/team/board.git",
        "git@github.com:team/board.git",
        "ssh://git@example.com/team/board.git",
    ],
)
def test_https_and_ssh_addresses_are_allowed(url):
    assert github.remote_kind(url) in ("https", "ssh")


@pytest.mark.parametrize(
    "url",
    [
        "ext::sh -c touch /tmp/x",
        "-oProxyCommand=touch",
        "http://example.com/board.git",
        "file:///tmp/board.git",
        "https://user:secret@github.com/team/board.git",
        "relative/board.git",
        " https://github.com/team/board.git",
        "https://github.com/team/board\nx",
        "",
    ],
)
def test_any_other_address_is_refused(url):
    with pytest.raises(team.TeamError):
        github.remote_kind(url)


def test_a_local_address_must_be_a_bare_repository(sandbox, project, origin):
    assert github.remote_kind(str(origin)) == "local"
    with pytest.raises(team.TeamError):
        github.remote_kind(str(project))  # A checkout, not a bare repository.


def test_the_project_needs_an_origin_and_a_safe_one(sandbox, project, monkeypatch):
    git("config", "--unset", "remote.origin.url", cwd=project)
    with pytest.raises(team.TeamError, match="no origin"):
        github.origin(project)
    git("config", "remote.origin.url", "ext::sh -c touch /tmp/x", cwd=project)
    with pytest.raises(team.TeamError):
        github.origin(project)


# ---- Making and joining the board


def test_the_board_is_a_branch_of_its_own_and_the_checkout_is_untouched(
    sandbox, origin, project, monkeypatch
):
    before = snapshot(project)
    created(project, monkeypatch, sandbox)
    roots = git("rev-list", "--max-parents=0", github.BRANCH, cwd=origin).splitlines()
    assert len(roots) == 1  # One history, with no parent: it shares nothing with the project's.
    assert git("rev-list", "--parents", "-n1", github.BRANCH, cwd=origin).split() == roots
    assert git("cat-file", "-s", f"{github.BRANCH}:{github.FILE}", cwd=origin) == "0"
    assert snapshot(project) == before
    assert github.BRANCH not in git("branch", "--list", cwd=project)


def test_the_private_copy_is_under_the_data_folder_not_the_checkout(
    sandbox, origin, project, monkeypatch
):
    mine = created(project, monkeypatch, sandbox)
    assert str(mine.folder).startswith(str(sandbox / "machine0" / "data"))
    assert not str(mine.folder).startswith(str(project))


def test_making_a_second_board_in_the_same_repository_is_refused(
    sandbox, origin, project, monkeypatch
):
    created(project, monkeypatch, sandbox)
    with pytest.raises(team.TeamError, match="already has a board"):
        github.create(project, github.origin(project))


def test_joining_a_repository_with_no_board_says_so(sandbox, origin, project, monkeypatch):
    switch(monkeypatch, sandbox, 0)
    with pytest.raises(board.BoardError, match="no board on GitHub"):
        github.join(project, github.origin(project))


def test_a_second_person_sees_what_the_first_planned(sandbox, origin, project, monkeypatch):
    first = created(project, monkeypatch, sandbox)
    first.plan([{"title": "Parse it", "detail": "Read the file.", "files": ["src/a.py"]}], "sam")
    second = clone(sandbox, origin, 1, monkeypatch)
    switch(monkeypatch, sandbox, 1)
    tasks = board.open_board(second).tasks()
    assert tasks["t1"].title == "Parse it"
    assert tasks["t1"].files == ("src/a.py",)


# ---- Each change


def test_each_change_is_one_commit_on_the_last_one(sandbox, origin, project, monkeypatch):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}, {"title": "Two", "after": ["t1"]}], "sam")
    mine.change("claim", "t1", who="sam")
    mine.change("done", "t1", "Finished.", who="sam")
    history = git("rev-list", "--parents", github.BRANCH, cwd=origin).splitlines()
    assert len(history) == 4  # The empty board, then three changes.
    assert all(len(line.split()) == 2 for line in history[:-1])
    authors = git("log", "--format=%an <%ae>", github.BRANCH, cwd=origin).splitlines()
    assert set(authors) == {"athena <athena@invalid>"}


def test_a_claim_taken_by_someone_else_is_refused_from_fresh_state(
    sandbox, origin, project, monkeypatch
):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    mine.change("claim", "t1", who="sam")
    other = clone(sandbox, origin, 1, monkeypatch)
    switch(monkeypatch, sandbox, 1)
    with pytest.raises(board.BoardError, match=r"already claimed by m[0-9a-f]{6}\.sam"):
        board.open_board(other).change("claim", "t1", who="kim")


def test_two_people_with_the_same_agent_cannot_end_each_others_work(
    sandbox, origin, project, monkeypatch
):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "claude")
    held = mine.change("claim", "t1", who="claude")
    other = clone(sandbox, origin, 1, monkeypatch)
    switch(monkeypatch, sandbox, 1)
    with pytest.raises(board.BoardError, match="Only"):
        board.open_board(other).change("done", "t1", "Mine now.", who="claude")
    switch(monkeypatch, sandbox, 0)
    # The name it was given back works too, as the crew uses it.
    assert mine.change("done", "t1", "Finished.", who=held.who).state == "done"


def test_asking_twice_with_the_same_request_changes_nothing(sandbox, origin, project, monkeypatch):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    first = mine.change("claim", "t1", who="sam", request=REQUEST)
    again = mine.change("claim", "t1", who="sam", request=REQUEST)
    assert first.state == again.state == "claimed"
    assert [e["kind"] for e in events_on(origin)] == ["add", "claim"]


# ---- Racing


def test_twenty_racing_claims_from_twenty_machines_have_one_winner(
    sandbox, origin, project, monkeypatch
):
    created(project, monkeypatch, sandbox).plan([{"title": "Only one"}], "sam")
    for number in range(1, 21):
        clone(sandbox, origin, number, monkeypatch)
    answers = race(sandbox, list(range(1, 21)), "claim", "t1")
    winners = [answer for answer in answers if "ok" in answer]
    assert len(winners) == 1, answers
    losers = [answer["no"] for answer in answers if "no" in answer]
    assert len(losers) == 19 and all("already claimed" in text for text in losers), losers
    assert [e["kind"] for e in events_on(origin)].count("claim") == 1


def test_twenty_racing_agents_each_get_a_different_task(sandbox, origin, project, monkeypatch):
    created(project, monkeypatch, sandbox).plan([{"title": f"Task {n}"} for n in range(20)], "sam")
    for number in range(1, 21):
        clone(sandbox, origin, number, monkeypatch)
    answers = race(sandbox, list(range(1, 21)), "next", "")
    got = [answer["ok"] for answer in answers if "ok" in answer]
    assert len(got) == 20 and len(set(got)) == 20, answers
    assert [e["kind"] for e in events_on(origin)].count("claim") == 20


def test_racers_sharing_one_private_copy_on_one_machine_still_have_one_winner(
    sandbox, origin, project, monkeypatch
):
    created(project, monkeypatch, sandbox).plan([{"title": "Only one"}], "sam")
    # Every clone is joined from this one machine, so they all share its private copy.
    for number in range(1, 21):
        clone(sandbox, origin, number, monkeypatch, config=0)
    answers = race(sandbox, list(range(1, 21)), "claim", "t1", config=0)
    assert len([answer for answer in answers if "ok" in answer]) == 1, answers
    assert [e["kind"] for e in events_on(origin)].count("claim") == 1


def test_a_board_that_keeps_moving_gives_up_after_its_tries(sandbox, origin, project, monkeypatch):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    monkeypatch.setattr(github, "ATTEMPTS", 2)
    monkeypatch.setattr(github.time, "sleep", lambda _seconds: None)
    refuse_every_push(monkeypatch)
    with pytest.raises(board.BoardError, match="kept changing the board"):
        mine.change("claim", "t1", who="sam")
    monkeypatch.undo()
    assert [e["kind"] for e in events_on(origin)] == ["add"]


# ---- Pushes that are refused, or whose answer is lost


def test_a_push_the_remote_refuses_never_reports_success(sandbox, origin, project, monkeypatch):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    hook = origin / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho 'no writes today' >&2\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    with pytest.raises(board.BoardError, match="didn't take the change"):
        mine.change("claim", "t1", who="sam")
    assert [e["kind"] for e in events_on(origin)] == ["add"]


def test_a_push_killed_before_it_lands_is_reported_as_not_done(
    sandbox, origin, project, monkeypatch
):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    lose_push_answer(monkeypatch, land=False)
    with pytest.raises(board.BoardError, match="didn't take the change"):
        mine.change("claim", "t1", who="sam")
    monkeypatch.undo()
    assert [e["kind"] for e in events_on(origin)] == ["add"]


def test_a_lost_answer_is_checked_and_counts_as_done_when_it_landed(
    sandbox, origin, project, monkeypatch
):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    lose_push_answer(monkeypatch, land=True)
    task = mine.change("claim", "t1", who="sam")
    monkeypatch.undo()
    assert task.state == "claimed"
    assert [e["kind"] for e in events_on(origin)] == ["add", "claim"]


def test_a_lost_answer_that_cant_be_checked_is_unconfirmed_not_success(
    sandbox, origin, project, monkeypatch
):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    lose_push_answer(monkeypatch, land=True, then_away=True)
    with pytest.raises(github.Unconfirmed, match="couldn't be read to check"):
        mine.change("claim", "t1", who="sam")
    monkeypatch.undo()
    assert [e["kind"] for e in events_on(origin)] == ["add", "claim"]


# ---- Network away


def test_with_github_away_claims_are_refused_and_notes_wait(sandbox, origin, project, monkeypatch):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    away = origin.with_name("away.git")
    origin.rename(away)
    with pytest.raises(remote.Unreachable, match=r"(?i)nothing was changed"):
        mine.change("claim", "t1", who="sam")
    with pytest.raises(board.Queued):
        mine.change("note", "t1", "Left a note.", who="sam")
    assert mine.count_waiting() == 1
    away.rename(origin)
    mine.change("claim", "t1", who="sam")  # The waiting note goes first, then the claim.
    assert [e["kind"] for e in events_on(origin)] == ["add", "note", "claim"]
    assert mine.count_waiting() == 0


# ---- Lines from the board are untrusted


def test_damaged_and_hostile_lines_never_crash_the_board(sandbox, origin, project, monkeypatch):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    mine.tasks()
    hostile = {"ts": 1, "id": "b" * 32, "kind": "add", "task": "t2", "title": "Bell\x07 \u202eX"}
    mine._publish(mine._text + JUNK + json.dumps(hostile) + "\n", mine._head, [])
    tasks = mine.tasks()
    assert set(tasks) == {"t1", "t2"}
    assert "\x07" not in tasks["t2"].title and "\u202e" not in tasks["t2"].title
    assert mine.change("claim", "t1", who="sam").state == "claimed"


def test_a_board_bigger_than_the_limit_is_refused(sandbox, origin, project, monkeypatch):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "One"}], "sam")
    monkeypatch.setattr(board, "MAX_BYTES", 100)
    with pytest.raises(board.BoardError, match="too big"):
        mine.tasks()


# ---- The crew rule: only what this machine planned may start agents here


def test_crew_starts_agents_only_on_tasks_this_machine_planned(
    sandbox, origin, project, monkeypatch
):
    mine = created(project, monkeypatch, sandbox)
    mine.plan([{"title": "Mine"}], "sam")
    other = clone(sandbox, origin, 1, monkeypatch)
    switch(monkeypatch, sandbox, 1)
    theirs = board.open_board(other)
    # The same name on their side changes nothing: it's on the board, not proof of anything.
    theirs.plan([{"title": "Theirs"}], "sam")

    switch(monkeypatch, sandbox, 0)
    tasks = board.open_board(project).tasks()
    assert crew.Crew(board.open_board(project))._mine(tasks["t1"])
    assert not crew.Crew(board.open_board(project))._mine(tasks["t2"])
    switch(monkeypatch, sandbox, 1)
    tasks = board.open_board(other).tasks()
    assert not crew.Crew(board.open_board(other))._mine(tasks["t1"])
    assert crew.Crew(board.open_board(other))._mine(tasks["t2"])


# ---- The person's commands: asked, one board per project, and never by an agent


def test_start_asks_a_person_and_says_what_anyone_could_do(
    sandbox, origin, project, monkeypatch, capsys
):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    assert fast.main(["start", "--github"]) == 0
    shown = capsys.readouterr().out
    assert "Anyone with write access" in shown and "public" in shown
    assert lines_on(origin) == []
    assert fast.main(["start", "--github"]) == 1  # Already a team here.


def test_an_agent_or_no_terminal_cannot_start_or_join(
    sandbox, origin, project, monkeypatch, capsys
):
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    assert fast.main(["start", "--github"]) == 1
    assert "Only a person" in capsys.readouterr().err
    monkeypatch.delenv("CLAUDECODE")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert fast.main(["join", "--github"]) == 1
    assert "Only a person" in capsys.readouterr().err


def test_a_project_with_a_hub_never_switches_to_github(sandbox, origin, project, monkeypatch):
    hub.remember(project, {"id": "0" * 24, "hub": "here"})
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    with pytest.raises(team.TeamError, match="already has a team"):
        fast._join_github(project, type("Options", (), {"invite": []})())


def test_join_then_status_then_leave_forgets_it_locally(
    sandbox, origin, project, monkeypatch, capsys
):
    created(project, monkeypatch, sandbox).plan([{"title": "One"}], "sam")
    switch(monkeypatch, sandbox, 1)
    git("clone", "-q", str(origin), str(sandbox / "joiner"))
    monkeypatch.chdir(sandbox / "joiner")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    assert fast.main(["join", "--github"]) == 0
    capsys.readouterr()
    assert fast.main(["status", "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["data"]["tasks"] == 1, status
    private = github._copy(github.board_id(github.origin(sandbox / "joiner")))
    assert private.exists()
    assert fast.main(["leave"]) == 0
    assert str(sandbox / "joiner") not in board.teams()
    assert not private.exists()
    assert board.teams() == {}
