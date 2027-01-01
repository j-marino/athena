"""The team's hub: who a key can be, what it can do, and what happens when the hub is away."""

import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from athena.core import board, ssh_sign
from athena.domains.fleet import team
from athena.tools.team import fast, hub, remote

KEY = "ssh-ed25519 " + "A" * 68
OTHER = "ssh-ed25519 " + "B" * 68
HOSTKEY = "ssh-ed25519 " + "C" * 68
REQUEST = "0" * 31


@pytest.fixture(autouse=True)
def nobody(monkeypatch):
    for name in ("CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "ATHENA_AGENT"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def project(tmp_path, monkeypatch):
    for kind in ("CONFIG", "DATA", "STATE"):
        monkeypatch.setenv(f"XDG_{kind}_HOME", str(tmp_path / "hub" / kind))
    folder = tmp_path / "project"
    (folder / ".git").mkdir(parents=True)
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture
def keys(tmp_path):
    return tmp_path / "authorized_keys"


@pytest.fixture
def started(project, keys):
    project_id = hub.start(project)

    def invite(name, key=KEY, length="1h", **more):
        where = {"host": "hub.test", "port": 2222, "user": "guest", "hostkey": HOSTKEY}
        return hub.invite(
            project_id, name, key, length, keys=keys, program="/bin/athena", **where, **more
        )

    return project_id, invite


def ask(project_id, who, action, number=1, **words):
    asked = {"action": action, "request": f"{REQUEST}{number:x}"[-32:].zfill(32), **words}
    return hub.answer(project_id, who, json.dumps(asked))


# ---- What an invite and a key line say


def test_an_invite_survives_a_chat_and_holds_no_secret(started):
    _id, invite = started
    made = invite("sam")
    assert team.read_invite(f"  {team.invite_text(made)}\n") == made
    assert "PRIVATE" not in team.invite_text(made)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("host=hub.test", "host=-oProxyCommand=evil"),
        ("user=guest", "user=-x"),
        ("port=2222", "port=99999"),
        ("port=2222", "port=²"),
        ("name=sam", "name=../x"),
        ("until=", "until=soon"),
        ("athena-team/1", "athena-team/2"),
        ("port=2222", ""),
    ],
)
def test_a_changed_invite_is_refused(started, old, new):
    text = team.invite_text(started[1]("sam")).replace(old, new)
    with pytest.raises(team.TeamError):
        team.read_invite(text)


def test_the_key_line_allows_one_command_until_a_time(started, keys):
    project_id, invite = started
    made = invite("sam", KEY + " sam@home\nssh-ed25519 smuggled")
    line = keys.read_text()
    assert line.count("\n") == 1 and "smuggled" not in line and "sam@home" not in line
    assert line.startswith(f'restrict,expiry-time="{team.stamp(made.until)}",command="/bin/athena ')
    assert f"serve-one --project {project_id} --as sam" in line


def test_a_path_that_could_change_the_command_is_refused():
    with pytest.raises(team.TeamError):
        team.key_line('/tmp/a"b', "0" * 24, "sam", KEY, datetime.now(UTC))


@pytest.mark.parametrize("length", ["0h", "31d", "forever", "1", "999d", "-1h"])
def test_an_invite_always_ends(length):
    with pytest.raises(team.TeamError):
        team.until(length)


def test_other_keys_are_never_touched(started, keys):
    mine = "# mine\nssh-rsa AAAA me@laptop\nssh-rsa BBBB athena-team:other:sam"
    keys.write_text(mine)
    keys.chmod(0o644)
    project_id, invite = started
    invite("sam")
    invite("sam", OTHER)  # A new invite replaces the old one.
    invite("kim")
    assert keys.read_text().startswith(mine + "\n")
    assert len(keys.read_text().splitlines()) == 5
    hub.remove(project_id, "sam", keys)
    hub.remove(project_id, "kim", keys)
    assert keys.read_text() == mine + "\n"
    assert stat.S_IMODE(keys.stat().st_mode) == 0o644


def test_a_linked_keys_file_is_left_alone(started, keys, tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("")
    keys.symlink_to(target)
    with pytest.raises(team.TeamError):
        started[1]("sam")
    assert target.read_text() == ""
    assert hub.members(started[0]) == {}


# ---- What a member may do


def test_the_name_comes_from_the_key_and_not_the_request(started):
    project_id, invite = started
    invite("sam")
    said = ask(project_id, "sam", "add", title="Fix it", added_by="owner", **{"as": "owner"})
    assert said["tasks"][0]["added_by"] == "sam"
    said = ask(project_id, "sam", "next", 2, agent="claude")
    assert said["tasks"][0]["who"] == "sam.claude"
    for agent in ("person", "x.y", "../a", "A b"):
        if agent == "person":
            assert ask(project_id, "sam", "note", 3, task="t1", text="x", agent=agent)["ok"]
            continue
        with pytest.raises(team.TeamError):
            ask(project_id, "sam", "note", 4, task="t1", text="x", agent=agent)


def test_a_member_cant_change_anothers_task_but_the_owner_can(started):
    project_id, invite = started
    invite("sam")
    invite("kim", OTHER)
    invite("jo", "ssh-ed25519 " + "D" * 68, owner=True)
    ask(project_id, "sam", "add", title="Mine")
    ask(project_id, "sam", "claim", 2, task="t1", agent="codex")
    with pytest.raises(board.BoardError, match="sam.codex"):
        ask(project_id, "kim", "release", 3, task="t1")
    with pytest.raises(board.BoardError):
        ask(project_id, "jo", "release", 4, task="t1", agent="claude")
    assert ask(project_id, "sam", "release", 5, task="t1")["ok"]
    ask(project_id, "sam", "claim", 6, task="t1")
    assert ask(project_id, "jo", "release", 7, task="t1")["tasks"][0]["state"] == "open"


def test_asking_twice_changes_nothing_more(started):
    project_id, invite = started
    invite("sam")
    invite("kim", OTHER)
    for number in range(2):
        ask(project_id, "sam", "add", number, title=f"Task {number}")
    first = ask(project_id, "sam", "next", 5)
    before = (hub.folder(project_id) / "board.jsonl").read_bytes()
    again = ask(project_id, "sam", "next", 5)
    assert first["changed"] == again["changed"] == "t1"
    assert (hub.folder(project_id) / "board.jsonl").read_bytes() == before
    with pytest.raises(board.BoardError):
        ask(project_id, "kim", "next", 5)


def test_removing_someone_ends_it_at_once_and_gives_back_their_tasks(started, keys):
    project_id, invite = started
    invite("sam")
    ask(project_id, "sam", "add", title="Half done")
    ask(project_id, "sam", "next", 2, agent="claude")
    line = keys.read_text()
    assert hub.remove(project_id, "sam", keys) == ["t1"]
    assert keys.read_text() == ""
    keys.write_text(line)  # Even if the key line came back.
    with pytest.raises(team.TeamError, match="ended"):
        ask(project_id, "sam", "list")
    assert hub.hub_board(project_id).tasks()["t1"].state == "open"


def test_an_invite_that_ran_out_is_refused_by_the_hub_too(started, monkeypatch):
    project_id, invite = started
    invite("sam")
    later = datetime.now(UTC) + timedelta(hours=2)

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return later

    monkeypatch.setattr(hub, "datetime", Later)
    with pytest.raises(team.TeamError, match="run out"):
        ask(project_id, "sam", "list")


def test_someone_never_invited_is_refused(started):
    for name in ("kim", "person", "../../x"):
        with pytest.raises(team.TeamError):
            ask(started[0], name, "list")


def test_two_people_cant_share_a_key(started):
    started[1]("sam")
    with pytest.raises(team.TeamError, match="sam already uses"):
        started[1]("kim")


@pytest.mark.parametrize("text", ["", "[]", "{}", "null", '{"action": []}', "[" * 9000])
def test_nonsense_is_refused(started, text):
    started[1]("sam")
    with pytest.raises(team.TeamError):
        hub.answer(started[0], "sam", text)


def test_a_command_gets_no_shell(started, monkeypatch, capsys):
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "cat /etc/passwd")
    assert hub.serve_one(started[0], "sam") == 1
    said = capsys.readouterr()
    assert said.out == "" and said.err.strip() == hub.NO_SHELL


def test_the_hub_keeps_the_board_it_had(project):
    board.Board(project).add("From before")
    project_id = hub.start(project)
    assert [task.title for task in board.open_board(project).tasks().values()] == ["From before"]
    assert stat.S_IMODE((hub.folder(project_id) / "board.jsonl").stat().st_mode) == 0o600


# ---- The member's side


@pytest.fixture
def joined(started, tmp_path, monkeypatch):
    """A second machine whose SSH reaches the first one's hub, until `away` is set."""
    project_id, invite = started
    made = invite("sam")
    here = {"away": False, "errors": "", "output": None, "sent": []}
    hub_home = {k: os.environ[k] for k in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME")}
    clone = tmp_path / "clone"
    (clone / ".git").mkdir(parents=True)

    def exchange(where, command, text):
        here["sent"].append(text)
        if here["errors"] or here["away"]:
            return 255, "", here["errors"] or "ssh: connect to host hub.test: timed out"
        if here["output"] is not None:
            return 0, here["output"], ""
        if command:
            return 1, "", hub.NO_SHELL
        with pytest.MonkeyPatch.context() as patch:
            for name, value in hub_home.items():
                patch.setenv(name, value)
            try:
                return 0, json.dumps(hub.answer(project_id, "sam", text)), ""
            except (team.TeamError, board.BoardError) as exc:
                return 0, json.dumps({"ok": False, "error": str(exc)}), ""

    for kind in ("CONFIG", "DATA", "STATE"):
        monkeypatch.setenv(f"XDG_{kind}_HOME", str(tmp_path / "sam" / kind))
    # Sam's own key, the one the invite allows, as `athena team key` would have left it.
    own = remote.key_file()
    own.parent.mkdir(parents=True)
    own.write_text("")
    own.with_name("id_ed25519.pub").write_text(KEY + " sam\n")
    monkeypatch.setattr(remote, "ask", lambda entry, text, command="": exchange(0, command, text))
    monkeypatch.chdir(clone)
    remote.join(clone, made)
    return here, project_id, clone


def test_joining_changes_which_board_the_project_uses(joined):
    _here, _id, clone = joined
    shared = board.open_board(clone)
    assert shared.shared
    shared.add("Ours", "Do it well")
    task = shared.change("next")
    assert (task.id, task.who, task.detail) == ("t1", "sam", "Do it well")
    assert shared.known()["t1"].who == "sam"


def test_a_hub_that_gives_a_shell_is_refused(joined, tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    invite = team.read_invite(
        f"athena-team/1 host=h port=22 user=u project={'0' * 24} name=sam "
        f"until=20990101000000Z hostkey={'C' * 68}"
    )
    monkeypatch.setattr(remote, "ask", lambda e, t, command="": (0, command[5:], ""))
    with pytest.raises(board.BoardError, match="gave you a shell"):
        remote.join(other, invite)
    assert str(other) not in board.teams()


def test_with_the_hub_away_claims_are_refused_and_notes_wait(joined):
    here, _id, clone = joined
    shared = board.open_board(clone)
    shared.add("One")
    shared.change("next")
    here["away"] = True
    for kind in ("next", "done", "release"):
        with pytest.raises(board.BoardError, match="didn't answer"):
            shared.change(kind, "t1")
    with pytest.raises(board.Queued):
        shared.change("note", "t1", "first")
    with pytest.raises(board.Queued):
        shared.change("note", "t1", "second")
    assert shared.count_waiting() == 2
    here["away"] = False
    notes = [note[2] for note in shared.tasks()["t1"].notes if note[0] == "note"]
    assert notes == ["first", "second"]
    assert shared.count_waiting() == 0


def test_notes_from_agents_at_the_same_moment_all_arrive(joined):
    here, _id, clone = joined
    board.open_board(clone).add("One")
    here["away"] = True

    def leave(number):
        with pytest.raises(board.Queued):
            board.open_board(clone).change("note", "t1", f"note {number}")

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(leave, range(24)))
    here["away"] = False
    notes = {note[2] for note in board.open_board(clone).tasks()["t1"].notes}
    assert notes == {f"note {number}" for number in range(24)}


def test_a_refused_waiting_note_is_kept_and_said(joined):
    here, _id, clone = joined
    shared = board.open_board(clone)
    here["away"] = True
    with pytest.raises(board.Queued):
        shared.change("note", "t9", "for nobody")
    here["away"] = False
    with pytest.raises(board.BoardError, match="refused 1 waiting"):
        shared.tasks()
    assert "for nobody" in next(shared.file.parent.glob("*.refused.jsonl")).read_text()
    assert shared.tasks() == {}


@pytest.mark.parametrize(
    ("errors", "said"),
    [
        ("guest@hub: Permission denied (publickey).", "refused your key"),
        ("Host key verification failed.", "isn't the one in your invite"),
    ],
)
def test_a_refusal_isnt_called_the_hub_being_away(joined, errors, said):
    here, _id, clone = joined
    here["errors"] = errors
    with pytest.raises(board.BoardError, match=said):
        board.open_board(clone).change("note", "t1", "text")
    assert board.open_board(clone).count_waiting() == 0


@pytest.mark.parametrize(
    "output",
    [
        "hello",
        "[]",
        '{"ok": true}',
        '{"ok": true, "changed": "t1", "tasks": []}',
        '{"ok": true, "changed": "", "tasks": [{"id": "../x"}]}',
    ],
)
def test_a_hub_that_talks_nonsense_is_an_error(joined, output):
    here, _id, clone = joined
    here["output"] = output
    with pytest.raises(board.BoardError, match="isn't a board"):
        board.open_board(clone).tasks()


def test_text_from_the_hub_is_cleaned(joined):
    here, _id, clone = joined
    task = {"id": "t1", "title": "a\x1b[2Jb\nc", "detail": "d\u202e", "added_by": "kim"}
    task |= {"after": ["t2;rm"], "state": "open", "who": "", "changed": 1, "notes": []}
    here["output"] = json.dumps({"ok": True, "changed": "", "tasks": [task]})
    found = board.open_board(clone).tasks()["t1"]
    assert (found.title, found.detail, found.after) == ("ab c", "d", ())


def test_a_shared_project_never_falls_back_to_its_own_board(joined, monkeypatch):
    _here, _id, clone = joined
    from athena.core import parts

    monkeypatch.setattr(parts, "provider", lambda kind: None)
    with pytest.raises(board.BoardError, match="needs the Fleet part"):
        board.open_board(clone)
    board.teams_file().write_text("{broken")
    with pytest.raises(board.BoardError):
        board.open_board(clone)


# ---- The commands


def test_only_a_person_at_a_terminal_can_invite_join_or_remove(project, monkeypatch, capsys):
    assert fast.main(["start"]) == 0
    monkeypatch.setattr("athena.tools.team.fast.hub.fingerprint", lambda key: "SHA256:x")
    invite = ["invite", "sam", KEY, "--address", "h", "--port", "1"]
    assert fast.main(invite) == 1
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setenv("CLAUDECODE", "1")
    for argv in (invite, ["remove", "sam"]):
        assert fast.main(argv) == 1
        assert "Only a person" in capsys.readouterr().err


def test_the_hub_lists_people_without_saying_theyre_gone(started, capsys):
    started[1]("sam")
    ask(started[0], "sam", "list")
    started[1]("kim", OTHER)
    capsys.readouterr()
    assert fast.main(["status", "--format", "agent"]) == 0
    said = capsys.readouterr().out
    assert "sam\tmember" in said and "just now" in said and "never" in said
    assert "offline" not in said


def test_a_key_is_made_once_and_only_its_public_half_is_shown(project, capsys):
    if not Path("/usr/bin/ssh-keygen").exists():
        pytest.skip("needs ssh-keygen")
    assert fast.main(["key", "--json"]) == 0
    first = json.loads(capsys.readouterr().out)["data"]
    assert fast.main(["key", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["data"] == first
    assert first["fingerprint"].startswith("SHA256:")
    assert stat.S_IMODE(remote.key_file().stat().st_mode) == 0o600
    assert not ssh_sign.make_key(remote.key_file(), "x")
    assert "PRIVATE" not in json.dumps(first)


async def test_the_task_page_follows_the_hub_and_says_when_its_away(joined):
    from athena.core.registry import Discovery
    from athena.tools.agents import TOOL
    from athena.tui.app import AthenaApp

    here, _id, clone = joined
    app = AthenaApp(Discovery(tools=[TOOL]))
    told = []
    async with app.run_test(size=(100, 30)) as pilot:
        pane = app.query_one("AgentsPane")
        app.notify = lambda text, **_more: told.append(text)

        async def until(condition):
            for _ in range(80):
                if condition():
                    return True
                await pilot.pause(0.05)
            return False

        board.open_board(clone).add("From a teammate", "Long detail")
        pane._ask_hub()
        assert await until(lambda: "From a teammate" in str(app.query_one("#agents-text").visual))
        assert "Long detail" in str(app.query_one("#agents-text").visual)
        pane._change(pane._edit, "claim", "t1")
        assert await until(lambda: "claimed by sam" in str(app.query_one("#agents-text").visual))
        here["away"] = True
        pane._ask_hub()
        pane._ask_hub()
        assert await until(lambda: told)
        await pilot.pause(0.2)
        assert len(told) == 1 and "didn't answer" in told[0]
        assert "From a teammate" in str(app.query_one("#agents-text").visual)


async def test_the_task_page_never_passes_off_its_own_board_as_the_teams(joined, monkeypatch):
    from athena.core import parts
    from athena.core.registry import Discovery
    from athena.tools.agents import TOOL
    from athena.tui.app import AthenaApp

    monkeypatch.setattr(parts, "provider", lambda kind: None)
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(100, 30)) as pilot:
        pane = app.query_one("AgentsPane")
        told = []
        app.notify = lambda text, **_more: told.append(text)
        pane._change(pane._board.add, "Lost?")
        await pilot.pause()
        assert "needs the Fleet part" in told[0]
        assert not pane._board.file.exists()


def test_plans_files_and_each_agents_name_reach_the_hub(joined):
    here, _id, clone = joined
    shared = board.open_board(clone)
    added = shared.plan(
        [{"id": "a", "title": "One", "files": ["a.py"], "area": "core"}, {"title": "Two"}], "lead"
    )
    first = added[0]
    assert (first.files, first.area, len(added)) == (("a.py",), "core", 2)
    clash = shared.add("Three", files=("a.py",), who="lead")
    assert shared.change("claim", first.id, who="ui-1").who.endswith(".ui-1")
    shared.change("claim", clash.id, who="ui-2")
    assert board.overlaps(shared.latest()[clash.id], shared.latest())


def test_an_older_hub_that_drops_files_is_an_error(joined, monkeypatch):
    here, _id, clone = joined
    real = hub._sent

    def older(tasks, full):
        return [{k: v for k, v in row.items() if k not in ("files", "area")}
                for row in real(tasks, full)]  # fmt: skip

    monkeypatch.setattr(hub, "_sent", older)
    shared = board.open_board(clone)
    shared.add("Plain")
    with pytest.raises(board.BoardError, match="older"):
        shared.add("With files", files=("a.py",))
