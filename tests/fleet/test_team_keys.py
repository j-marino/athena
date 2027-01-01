"""Several keys, GitHub names, a saved address, and which key a person joins with.

Nothing here reaches GitHub or a real hub: the fetch is a fake, and HOME is a temporary folder.
"""

import json
import shutil
import stat
import urllib.error
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from athena.core import board, ssh_sign
from athena.domains.fleet import team
from athena.tools.team import fast, github_keys, hub, remote

HOSTKEY = "ssh-ed25519 " + "H" * 68
JOINED_ID = "0" * 24  # The id of a board this machine joined, not one it hosts.


def ed25519(letter: str) -> str:
    return f"ssh-ed25519 {letter * 68}"


KEY, OTHER, THIRD = ed25519("A"), ed25519("B"), ed25519("C")


@pytest.fixture(autouse=True)
def nobody(monkeypatch):
    for name in ("CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "ATHENA_AGENT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    # The invite names this program in the key line, so the test doesn't depend on PATH.
    monkeypatch.setattr(hub.shutil, "which", lambda name: "/bin/athena")


@pytest.fixture
def project(tmp_path, monkeypatch):
    for kind in ("CONFIG", "DATA", "STATE"):
        monkeypatch.setenv(f"XDG_{kind}_HOME", str(tmp_path / "hub" / kind))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home" / ".ssh").mkdir(parents=True)
    folder = tmp_path / "project"
    (folder / ".git").mkdir(parents=True)
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture
def keys(tmp_path):
    return tmp_path / "home" / ".ssh" / "authorized_keys"


@pytest.fixture
def host_key(tmp_path):
    path = tmp_path / "ssh_host_ed25519_key.pub"
    path.write_text(HOSTKEY + " root@hub\n")
    return path


@pytest.fixture
def github(monkeypatch):
    """GitHub's published keys, by name. A name not here answers like a missing user."""
    answers, asked = {}, []

    def fetch(name):
        asked.append(name)
        if name not in answers:
            raise team.TeamError(f"GitHub answered 404 for {name}. Check the name.")
        return answers[name]

    monkeypatch.setattr(github_keys, "fetch", fetch)
    return answers, asked


def person(monkeypatch, word="sam"):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": word)


def invite_as(project_id, keys_file, name, who, length="1h"):
    return hub.invite(
        project_id,
        name,
        who,
        length,
        keys=keys_file,
        host="hub.test",
        port=2222,
        user="guest",
        hostkey=HOSTKEY,
        program="/bin/athena",
    )


def reply(capsys):
    """The JSON answer, after any question `_agree` printed first."""
    out = capsys.readouterr().out
    return json.loads(out[out.index("{") :])["data"]


def invite_args(host_key, *more):
    """Invite sam on the hub at hub.test. Add --json to read the answer with `reply`."""
    return [
        "invite",
        "sam",
        "--address",
        "hub.test",
        "--port",
        "2222",
        "--host-key",
        str(host_key),
        *more,
    ]


# ---- GitHub names and the fetch


@pytest.mark.parametrize(
    "name",
    [
        "-sam",
        "sam-",
        "sa--m",
        "sam_x",
        "sam.x",
        "a" * 40,
        "",
        "sam/../x",
        "sam?x=1",
        "sam%2f",
        "ünï",
    ],
)
def test_a_bad_github_name_is_refused(name):
    with pytest.raises(team.TeamError):
        github_keys.username(name)


@pytest.mark.parametrize("name", ["samhub", "sam-hub", "a", "A1-b2", "x" * 39])
def test_a_github_name_is_letters_digits_and_single_hyphens(name):
    assert github_keys.keys_url(name) == f"https://github.com/{name}.keys"


def test_the_fetch_asks_one_fixed_address_and_sends_nothing_about_us(monkeypatch):
    class Opener:
        addheaders = []

        def open(self, url, timeout):
            raise AssertionError("fetch must build the opener, not use one")

    seen = {}

    def build(*handlers):
        seen["handlers"] = handlers
        return Opener()

    monkeypatch.setattr(github_keys.urllib.request, "build_opener", build)
    monkeypatch.setattr(github_keys, "request", lambda name, opener: (name, opener))
    name, opener = github_keys.fetch("samhub")
    assert name == "samhub"
    assert github_keys._NoRedirects in seen["handlers"]
    assert opener.addheaders == [("User-Agent", "athena-team/1"), ("Accept", "text/plain")]


class Answer:
    def __init__(self, data: bytes, status: int = 200):
        self.data, self.status = data, status

    def read(self, size=-1):
        return self.data[:size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, answer=None, error=None):
        self.answer, self.error, self.asked = answer, error, []

    def open(self, url, timeout):
        self.asked.append((url, timeout))
        if self.error:
            raise self.error
        return self.answer


def test_the_request_goes_to_github_with_a_timeout_and_nothing_else():
    opener = FakeOpener(Answer(f"{KEY}\n".encode()))
    assert github_keys.request("samhub", opener) == f"{KEY}\n"
    assert opener.asked == [("https://github.com/samhub.keys", 10)]


def test_a_redirect_is_refused_and_never_followed():
    handler = github_keys._NoRedirects()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/") is None
    moved = urllib.error.HTTPError("https://github.com/samhub.keys", 302, "Found", {}, None)
    with pytest.raises(team.TeamError, match="doesn't follow redirects"):
        github_keys.request("samhub", FakeOpener(error=moved))


def test_a_failed_or_slow_fetch_adds_nothing():
    gone = urllib.error.HTTPError("https://github.com/samhub.keys", 404, "Not Found", {}, None)
    with pytest.raises(team.TeamError, match="404"):
        github_keys.request("samhub", FakeOpener(error=gone))
    with pytest.raises(team.TeamError, match="Nothing was added"):
        github_keys.request("samhub", FakeOpener(error=TimeoutError("slow")))


def test_an_oversized_answer_is_refused():
    big = Answer(b"x" * (github_keys.MAX_BYTES + 1))
    with pytest.raises(team.TeamError, match="too large"):
        github_keys.request("samhub", FakeOpener(big))


def test_an_answer_that_isnt_text_is_refused():
    with pytest.raises(team.TeamError, match="isn't text"):
        github_keys.request("samhub", FakeOpener(Answer(b"\xff\xfe")))


def test_no_ed25519_key_says_so_and_points_to_athena_team_key(
    project, monkeypatch, capsys, github, host_key
):
    answers, _asked = github
    answers["samhub"] = "ssh-rsa AAAA old@laptop\necdsa-sha2-nistp256 BBBB\n"
    hub.start(project)
    person(monkeypatch)
    assert fast.main(invite_args(host_key, "--github", "samhub")) == 1
    said = capsys.readouterr().err
    assert "no ed25519 key" in said and "athena team key" in said


def test_a_github_invite_asks_only_a_person_and_names_the_key_before_fetching(
    project, monkeypatch, capsys, github, host_key
):
    answers, asked = github
    answers["samhub"] = f"{KEY}\n"
    hub.start(project)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setenv("CLAUDECODE", "1")
    assert fast.main(invite_args(host_key, "--github", "samhub")) == 1
    assert "Only a person" in capsys.readouterr().err
    assert asked == []  # An agent's request never reaches GitHub.


def test_a_bad_github_name_is_refused_before_any_request(project, monkeypatch, github, host_key):
    _answers, asked = github
    hub.start(project)
    person(monkeypatch)
    assert fast.main(invite_args(host_key, "--github", "sam_hub")) == 1
    assert asked == []


def test_exactly_one_of_a_key_or_github_is_needed(project, monkeypatch, capsys, github, host_key):
    _answers, asked = github
    hub.start(project)
    person(monkeypatch)
    assert fast.main(invite_args(host_key)) == 1
    assert fast.main(invite_args(host_key, KEY, "--github", "samhub")) == 1
    assert "not both" in capsys.readouterr().err
    assert asked == []


# ---- Several keys in one member


def test_github_keys_each_get_a_line_under_one_mark(project, monkeypatch, capsys, github, host_key):
    answers, _asked = github
    answers["samhub"] = f"{KEY} one@a\nssh-rsa AAAA old@laptop\n{OTHER}\n{THIRD} three\n"
    project_id = hub.start(project)
    person(monkeypatch)
    assert fast.main(invite_args(host_key, "--github", "samhub", "--json")) == 0
    data = reply(capsys)
    assert len(data["keys"]) == 3
    lines = keys_file_lines()
    assert len(lines) == 3 and all(
        line.endswith(f" athena-team:{project_id}:sam") for line in lines
    )
    members = json.loads((hub.folder(project_id) / "members.json").read_text())
    assert members["sam"]["keys"] == [KEY, OTHER, THIRD]
    invited = team.read_invite(data["invite"])
    assert invited.fingerprints == tuple(team.fingerprint_of(key) for key in [KEY, OTHER, THIRD])


def keys_file_lines():
    return (Path.home() / ".ssh" / "authorized_keys").read_text().splitlines()


def test_at_most_five_keys_are_used_and_the_rest_are_said(
    project, monkeypatch, capsys, github, host_key
):
    answers, _asked = github
    letters = "ABCDEFG"
    answers["samhub"] = "".join(f"{ed25519(letter)}\n" for letter in letters)
    hub.start(project)
    person(monkeypatch)
    assert fast.main(invite_args(host_key, "--github", "samhub", "--json")) == 0
    assert len(reply(capsys)["keys"]) == 5
    assert len(keys_file_lines()) == 5


def test_a_new_invite_replaces_every_old_key_of_the_name(project, keys):
    project_id = hub.start(project)
    invite_as(project_id, keys, "sam", [KEY, OTHER])
    assert len(keys.read_text().splitlines()) == 2
    invite_as(project_id, keys, "sam", [THIRD])
    lines = keys.read_text().splitlines()
    assert len(lines) == 1 and THIRD in lines[0] and KEY not in lines[0]
    assert hub.members(project_id)["sam"]["keys"] == [THIRD]


def test_removing_a_member_ends_every_key_and_keeps_the_others(project, keys):
    project_id = hub.start(project)
    invite_as(project_id, keys, "sam", [KEY, OTHER])
    invite_as(project_id, keys, "kim", [THIRD])
    hub.remove(project_id, "sam", keys)
    lines = keys.read_text().splitlines()
    assert len(lines) == 1 and f"athena-team:{project_id}:kim" in lines[0]
    with pytest.raises(team.TeamError, match="ended"):
        hub.answer(project_id, "sam", json.dumps({"action": "list"}))


def test_no_key_may_belong_to_two_members_even_the_second_of_several(project, keys):
    project_id = hub.start(project)
    invite_as(project_id, keys, "sam", [KEY, OTHER])
    with pytest.raises(team.TeamError, match="sam already uses"):
        invite_as(project_id, keys, "kim", [THIRD, OTHER])
    assert "kim" not in hub.members(project_id)
    invite_as(project_id, keys, "kim", [THIRD])
    assert hub.members(project_id)["kim"]["keys"] == [THIRD]


def test_more_than_five_keys_are_refused_by_the_hub_too(project, keys):
    project_id = hub.start(project)
    six = [ed25519(letter) for letter in "ABCDEF"]
    with pytest.raises(team.TeamError, match="1 to 5"):
        invite_as(project_id, keys, "sam", six)
    assert not keys.exists()


def test_a_members_file_from_the_last_version_still_loads_and_counts(project, keys):
    project_id = hub.start(project)
    until = team.stamp(datetime.now(UTC) + timedelta(hours=1))
    members = hub.folder(project_id) / "members.json"
    members.write_text(json.dumps({"sam": {"key": KEY, "until": until, "role": "member"}}))
    end = datetime.now(UTC) + timedelta(hours=1)
    keys.parent.mkdir(parents=True, exist_ok=True)
    keys.write_text(team.key_line("/bin/athena", project_id, "sam", KEY, end) + "\n")
    assert hub.members(project_id)["sam"]["key"] == KEY
    with pytest.raises(team.TeamError, match="sam already uses"):
        invite_as(project_id, keys, "kim", [KEY])
    assert hub.answer(project_id, "sam", json.dumps({"action": "list"}))["ok"] is True
    assert hub.remove(project_id, "sam", keys) == []
    assert keys.read_text() == ""


# ---- Invites: fingerprints, and the old form


def test_an_invite_carries_the_fingerprints_and_reads_back(project, keys):
    project_id = hub.start(project)
    made = invite_as(project_id, keys, "sam", [KEY, OTHER])
    text = team.invite_text(made)
    assert " keys=SHA256:" in text and "PRIVATE" not in text
    assert team.read_invite(f"  {text}\n") == made
    assert len(made.fingerprints) == 2


def test_an_invite_from_before_fingerprints_is_still_accepted():
    old = (
        "athena-team/1 host=hub.test port=2222 user=guest project="
        f"{'0' * 24} name=sam until=20990101000000Z hostkey={'H' * 68}"
    )
    read = team.read_invite(old)
    assert read.fingerprints == () and read.name == "sam"


@pytest.mark.parametrize(
    "keys_field",
    [
        "keys=",
        "keys=SHA256:short",
        "keys=SHA256:" + "a" * 43 + '"command=evil',
        "keys=" + ",".join(["SHA256:" + "a" * 43] * 6),
        "keys=SHA256:" + "a" * 43 + " keys=SHA256:" + "b" * 43,
    ],
)
def test_a_bad_keys_field_is_refused(keys_field):
    text = (
        f"athena-team/1 host=hub.test port=2222 user=guest project={'0' * 24} name=sam "
        f"until=20990101000000Z hostkey={'H' * 68} {keys_field}"
    )
    with pytest.raises(team.TeamError):
        team.read_invite(text)


def test_the_fingerprints_are_the_ones_ssh_keygen_shows(tmp_path):
    if not shutil.which("ssh-keygen"):
        pytest.skip("needs ssh-keygen")
    made = ssh_sign.make_key(tmp_path / "id_test", "athena-test")
    assert made
    line = (tmp_path / "id_test.pub").read_text()
    assert team.fingerprint_of(line) == ssh_sign.fingerprint(team.public_key(line))
    assert team.fingerprint_of("not a key") == ""


# ---- Hostile text in the answer


def test_hostile_text_never_reaches_authorized_keys(project, keys, monkeypatch, github, host_key):
    answers, _asked = github
    answers["samhub"] = (
        'restrict,command="cat /etc/passwd" ' + f"{KEY}\n"
        f'{OTHER} command="evil"\n'
        f'{THIRD}\tno-pty,command="smuggled"\n'
        "\n\x1b[2J" + "garbage\n"
    )
    project_id = hub.start(project)
    person(monkeypatch)
    assert fast.main(invite_args(host_key, "--github", "samhub")) == 0
    lines = keys_file_lines()
    assert len(lines) == 2  # The first is skipped whole: an option came before its key.
    for line in lines:
        assert line.startswith("restrict,expiry-time=")
        assert "evil" not in line and "passwd" not in line and "smuggled" not in line
        assert "no-pty" not in line and "garbage" not in line
    assert hub.members(project_id)["sam"]["keys"] == [OTHER, THIRD]


def test_the_key_text_is_cut_to_type_and_key_only():
    text = f'restrict {KEY} evil\n{OTHER} x\x85{THIRD} comment "quoted"'
    assert github_keys.ed25519_keys(text) == [OTHER, THIRD]


# ---- Where the hub is


def test_start_saves_the_address_and_checks_the_rest(project, monkeypatch, capsys, host_key):
    monkeypatch.setattr(fast, "HOST_KEY", str(host_key))
    assert fast.main(["start", "--address", "hub.test", "--port", "2222", "--json"]) == 0
    data = reply(capsys)
    checks = {row["check"]: row["result"] for row in data["checks"]}
    assert checks == {"address": "ok", "port": "ok", "host key": "ok", "sshd": "skipped"}
    assert any("sshd -t" in command for command in data["person_runs"])
    assert hub.saved_address(data["project"]) == ("hub.test", 2222)
    assert stat.S_IMODE((hub.folder(data["project"]) / "address.json").stat().st_mode) == 0o600


def test_port_22_fails_the_checklist_and_skips_the_commands(project, monkeypatch, capsys, host_key):
    monkeypatch.setattr(fast, "HOST_KEY", str(host_key))
    assert fast.main(["start", "--address", "hub.test", "--port", "22", "--json"]) == 0
    data = reply(capsys)
    assert {row["check"]: row["result"] for row in data["checks"]}["port"] == "failed"
    assert data["person_runs"] == []


def test_no_flags_skips_the_address_and_port(project, monkeypatch, capsys, host_key):
    monkeypatch.setattr(fast, "HOST_KEY", str(host_key))
    assert fast.main(["start", "--json"]) == 0
    checks = {row["check"]: row["result"] for row in reply(capsys)["checks"]}
    assert checks.pop("host key") == "ok"
    assert checks == {"address": "skipped", "port": "skipped", "sshd": "skipped"}


def test_a_missing_host_key_fails_the_checklist(project, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(fast, "HOST_KEY", str(tmp_path / "nope.pub"))
    assert fast.main(["start", "--address", "hub.test", "--port", "2222", "--json"]) == 0
    assert {row["check"]: row["result"] for row in reply(capsys)["checks"]}["host key"] == "failed"


def test_address_needs_its_port_too(project, capsys):
    assert fast.main(["start", "--address", "hub.test"]) == 1
    assert "together" in capsys.readouterr().err


def test_invites_use_the_saved_address_and_a_flag_overrides_it(
    project, monkeypatch, capsys, host_key
):
    monkeypatch.setattr(fast, "HOST_KEY", str(host_key))
    fast.main(["start", "--address", "hub.test", "--port", "2222", "--json"])
    capsys.readouterr()
    person(monkeypatch)
    assert fast.main(["invite", "sam", KEY, "--host-key", str(host_key), "--json"]) == 0
    assert "host=hub.test port=2222" in reply(capsys)["invite"]
    person(monkeypatch, "kim")
    assert (
        fast.main(
            [
                "invite",
                "kim",
                OTHER,
                "--address",
                "other.test",
                "--port",
                "2300",
                "--host-key",
                str(host_key),
                "--json",
            ]
        )
        == 0
    )
    assert "host=other.test port=2300" in reply(capsys)["invite"]


def test_an_invite_without_any_address_says_what_to_do(project, monkeypatch, capsys, host_key):
    hub.start(project)
    person(monkeypatch)
    assert fast.main(["invite", "sam", KEY, "--host-key", str(host_key)]) == 1
    assert "athena team start --address" in capsys.readouterr().err


# ---- Which key a person joins with


def own_key_files(project_id, public):
    """Athena's own key, as `athena team key` leaves it, with the public half given."""
    own = remote.key_file()
    own.parent.mkdir(parents=True, exist_ok=True)
    own.write_text("")
    own.with_name("id_ed25519.pub").write_text(public + "\n")
    return own


def invite_for(project_id, fingerprints):
    until = datetime.now(UTC) + timedelta(hours=1)
    return team.Invite(
        "hub.test", 2222, "guest", project_id, "sam", until, HOSTKEY, tuple(fingerprints)
    )


def test_an_old_invite_uses_athena_key_as_before(project):
    project_id = hub.start(project)
    own = own_key_files(project_id, KEY)
    invite = invite_for(project_id, ())
    assert remote.choose_key(invite) == remote.Key(str(own))


def test_athena_key_wins_when_the_invite_allows_it(project, monkeypatch):
    project_id = hub.start(project)
    own = own_key_files(project_id, KEY)
    work = Path.home() / ".ssh" / "work"
    work.write_text("-----not read-----\n")
    work.with_name("work.pub").write_text(f"{KEY} me@work\n")
    invite = invite_for(project_id, [team.fingerprint_of(KEY)])
    assert remote.choose_key(invite) == remote.Key(str(own))


def test_a_key_in_ssh_with_its_private_half_is_used_from_its_file(project, monkeypatch):
    project_id = hub.start(project)
    ssh = Path.home() / ".ssh"
    private = ssh / "work"
    private.write_text("-----not read-----\n")
    private.with_name("work.pub").write_text(f"{OTHER} me@work\n")
    monkeypatch.setattr(remote, "_agent_fingerprints", lambda: pytest.fail("asked the agent"))
    invite = invite_for(project_id, [team.fingerprint_of(OTHER)])
    assert remote.choose_key(invite) == remote.Key(str(private))


def test_a_key_only_the_agent_holds_is_used_through_it(project, monkeypatch):
    project_id = hub.start(project)
    public = Path.home() / ".ssh" / "agent.pub"
    public.write_text(f"{THIRD} me@agent\n")
    held = {team.fingerprint_of(THIRD)}
    monkeypatch.setattr(remote, "_agent_fingerprints", lambda: held)
    invite = invite_for(project_id, [team.fingerprint_of(THIRD)])
    chosen = remote.choose_key(invite)
    assert chosen == remote.Key(str(public), agent=True)
    entry = {"id": project_id, "host": "hub.test", "port": 2222, "user": "guest"}
    flags = remote.destination(entry | {"key": chosen.path, "via_agent": True})
    assert "IdentitiesOnly=yes" in flags and "IdentityAgent=none" not in flags
    assert flags[flags.index("-i") + 1] == str(public)
    plain = remote.destination(entry | {"key": chosen.path})
    assert "IdentityAgent=none" in plain


def test_no_matching_key_says_exactly_what_to_do_next(project, capsys, monkeypatch):
    project_id = JOINED_ID  # A project that joins someone's board, not one that is a hub.
    own_key_files(project_id, OTHER)
    invite = invite_for(project_id, [team.fingerprint_of(THIRD)])
    with pytest.raises(team.TeamError, match="athena team key"):
        remote.choose_key(invite)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr(remote, "ask", lambda entry, text, command="": (255, "", "timed out"))
    text = team.invite_text(invite)
    assert fast.main(["join", text]) == 1
    assert "athena team key" in capsys.readouterr().err


def test_a_joined_project_saves_the_chosen_key_and_uses_it(project, monkeypatch):
    project_id = JOINED_ID
    ssh = Path.home() / ".ssh"
    private = ssh / "work"
    private.write_text("-----not read-----\n")
    private.with_name("work.pub").write_text(f"{THIRD} me@work\n")
    seen = []

    def fake(entry, text, command=""):
        seen.append(entry)
        if command:
            return 1, "", hub.NO_SHELL
        return 0, json.dumps({"ok": True, "changed": "", "tasks": []}), ""

    monkeypatch.setattr(remote, "ask", fake)
    invite = invite_for(project_id, [team.fingerprint_of(THIRD)])
    remote.join(project, invite)
    saved = board.teams()[str(project)]
    assert saved["key"] == str(private) and saved["via_agent"] is False
    flags = remote.destination(saved)
    assert flags[flags.index("-i") + 1] == str(private)
    assert "IdentityAgent=none" in flags


def test_join_prints_the_next_steps_and_the_first_ready_task(project, monkeypatch, capsys):
    project_id = JOINED_ID
    ssh = Path.home() / ".ssh"
    ssh.joinpath("work").write_text("-----not read-----\n")
    ssh.joinpath("work.pub").write_text(f"{THIRD} me@work\n")
    task = {
        "id": "t1",
        "title": "Write it",
        "detail": "",
        "added_by": "owner",
        "after": [],
        "state": "open",
        "who": "",
        "changed": 1,
        "notes": [],
    }

    def fake(entry, text, command=""):
        if command:
            return 1, "", hub.NO_SHELL
        return 0, json.dumps({"ok": True, "changed": "", "tasks": [task]}), ""

    monkeypatch.setattr(remote, "ask", fake)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    invite = team.invite_text(invite_for(project_id, [team.fingerprint_of(THIRD)]))
    assert fast.main(["join", invite, "--json"]) == 0
    data = reply(capsys)
    assert data["first_ready"] == "t1"
    assert "athena agent task next --format agent" in data["next"]
