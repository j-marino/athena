"""Planning and sharing out work: whole plans, clashes over files, and work that goes nowhere."""

import io
import json

import pytest

from athena.core import agent_cli, board


@pytest.fixture(autouse=True)
def project(tmp_path, monkeypatch):
    for name in board._AGENTS:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "project" / ".git").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "project")


def _run(capsys, *words):
    code = agent_cli.run_agent(["task", *words, "--format", "agent"])
    return code, capsys.readouterr().out


PLAN = [
    {"id": "parse", "title": "Parser", "files": ["src/parse.py"], "area": "core"},
    {"id": "docs", "title": "Docs", "files": ["./docs//"]},
    {"title": "Join them", "after": ["parse", "docs"], "detail": "Check both."},
]


def test_a_plan_is_added_in_one_go(capsys, monkeypatch):
    board.Board().add("Here before")
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(PLAN)))
    code, said = _run(capsys, "add", "--from", "-", "--as", "lead")
    assert code == 0 and "added=3" in said
    tasks = board.Board().tasks()
    assert tasks["t4"].after == ("t2", "t3")
    assert (tasks["t2"].files, tasks["t2"].area) == (("src/parse.py",), "core")
    assert tasks["t3"].files == ("docs",)


@pytest.mark.parametrize(
    ("row", "problem"),
    [
        ({"title": ""}, "title"),
        ({"title": "x", "after": ["nope"]}, "no task nope"),
        ({"title": "x", "after": "parse"}, "must be a list"),
        ({"title": "x", "files": ["../secret"]}, "project's folder"),
        ({"title": "x", "files": ["/etc/passwd"]}, "project's folder"),
        ({"title": "x", "id": "parse"}, "Two tasks"),
        ({"title": "x", "owner": "me"}, "has no"),
        ("x", "looks like"),
    ],
)
def test_one_bad_task_means_none_are_added(row, problem):
    with pytest.raises(board.BoardError, match=problem):
        board.Board().plan([*PLAN, row])
    assert board.Board().tasks() == {}


def test_asking_for_the_same_plan_twice_adds_it_once():
    here = board.Board()
    first = [task.id for task in here.plan(PLAN, "lead", "r1")]
    assert [task.id for task in here.plan(PLAN, "lead", "r1")] == first == ["t1", "t2", "t3"]
    assert len(here.tasks()) == 3


def test_next_avoids_files_someone_is_in_and_warns_if_it_cannot(capsys):
    here = board.Board()
    here.add("One", files=("src",))
    here.add("Two", files=("src/a.py",))
    here.add("Three", files=("srcs/a.py",))
    here.change("claim", "t1", who="ann")
    assert here.change("next", who="bob").id == "t3"
    _code, said = _run(capsys, "next", "--as", "cat")
    assert "task=t2" in said and "Also being changed now: src/a.py: t1 (ann)" in said


def test_next_takes_what_others_wait_for_first():
    here = board.Board()
    for title in ("Alone", "Needed"):
        here.add(title)
    here.add("Later", after=("t2",))
    assert here.change("next", who="ann").id == "t2"


def test_next_stays_in_the_area_an_agent_knows():
    here = board.Board()
    for title, area in (("A", "api"), ("B", "ui"), ("C", "api")):
        here.add(title, area=area)
    here.change("claim", "t1", who="ann")
    here.change("done", "t1", "ok", "ann")
    assert here.change("next", who="ann").id == "t3"


def test_files_found_on_the_way_warn_the_next_agent():
    here = board.Board()
    here.add("One")
    here.add("Two", files=("b.py",))
    here.change("claim", "t1", who="ann")
    here.change("note", "t1", "It's in b.py", "ann", files=("b.py",))
    tasks = here.tasks()
    assert board.overlaps(tasks["t2"], tasks) == ["b.py: t1 (ann)"]


def test_finishing_and_taking_the_next_is_one_call(capsys):
    here = board.Board()
    here.add("One")
    here.add("Two", after=("t1",))
    here.change("claim", "t1", who="ann")
    code, said = _run(capsys, "done", "t1", "Fixed it", "--next", "--as", "ann")
    assert code == 0 and "task=t2 state=claimed finished=t1" in said
    assert "From t1 (ann): Fixed it" in said
    code, said = _run(capsys, "done", "t2", "All done", "--next", "--as", "ann")
    assert code == 0 and "state=done finished=t2" in said and "Don't keep asking" in said


def test_an_agent_with_nothing_to_take_is_told_why():
    here = board.Board()
    here.add("One")
    here.change("claim", "t1", who="ann")
    with pytest.raises(board.BoardError, match=r"Others hold t1 \(ann\).*Don't keep asking"):
        here.change("next", who="bob")


def test_work_given_up_again_and_again_waits_for_its_planner():
    here = board.Board()
    here.add("Hard", who="lead")
    for agent in ("ann", "bob", "cat"):
        here.change("next", who=agent)
        here.change("release", "t1", "No luck", agent)
    with pytest.raises(board.BoardError, match="planner must add a note: t1"):
        here.change("next", who="dan")
    here.change("note", "t1", "I was here", "dan")
    assert board.is_stuck(here.tasks()["t1"])
    here.change("note", "t1", "Try the cache", "lead")
    assert here.change("next", who="dan").id == "t1"


def test_only_a_planner_may_give_back_work_whose_agent_went_quiet(monkeypatch):
    here = board.Board()
    here.add("One", who="lead")
    here.change("claim", "t1", who="ann")
    with pytest.raises(board.BoardError, match="ann's"):
        here.change("release", "t1", who="lead")
    monkeypatch.setattr(board, "QUIET_SECONDS", -1)
    with pytest.raises(board.BoardError, match="ann's"):
        here.change("release", "t1", who="bob")
    with pytest.raises(board.BoardError, match="ann's"):
        here.change("done", "t1", "Mine now", "lead")
    assert here.change("release", "t1", who="lead").state == "open"


def test_the_prompt_is_short_and_says_who_and_where(capsys):
    board.Board().add("One", "SECRET DETAIL")
    code, said = _run(capsys, "prompt", "t1", "--as", "ann")
    assert code == 0 and "task claim t1 --as ann" in said and "project" in said
    # The detail is someone else's words, so it only ever comes marked as data.
    assert "SECRET DETAIL" not in said and len(said.encode()) < 1600


def test_the_full_command_line_has_every_option_too():
    import typer

    from athena.core import agent_typer

    full = typer.main.get_command(agent_typer.build()).commands
    fast = agent_cli._parser()._subparsers._group_actions[0].choices
    for name, parser in fast.items():
        wanted = {o for action in parser._actions for o in action.option_strings} - {"-h", "--help"}
        if name == "hook":  # It answers in the hook's own format.
            wanted -= {"--json", "--format"}
        assert wanted <= {o for param in full[name].params for o in param.opts}, name
