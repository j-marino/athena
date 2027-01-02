"""What a person lets agents do for a while: only they give it, and it always runs out."""

import json
import stat
from concurrent.futures import ThreadPoolExecutor

import pytest

from athena.core import agent_cli, board, grants, grants_cli


def test_nothing_is_allowed_until_it_is_given_and_it_runs_out():
    for kind, target in (("fix", ""), ("outside", ""), ("scan", "192.168.1.0/24")):
        with pytest.raises(grants.GrantError, match="athena agent allow"):
            grants.spend(kind, target)
        grants.give(kind, target, 2, 60)
        assert [grants.spend(kind, target), grants.spend(kind, target)] == [1, 0]
        with pytest.raises(grants.GrantError):
            grants.spend(kind, target)
    assert stat.S_IMODE(grants._file().stat().st_mode) == 0o600 and grants.active() == {}


def test_time_ends_it(monkeypatch):
    grants.give("fix", "", 5, 1)
    now = grants.time.time()
    monkeypatch.setattr(grants.time, "time", lambda: now + 61)
    with pytest.raises(grants.GrantError):
        grants.spend("fix")


def test_many_at_once_never_spend_more_than_was_given():
    grants.give("fix", "", 5, 60)

    def one(_):
        try:
            return grants.spend("fix") >= 0
        except grants.GrantError:
            return False

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(one, range(40))) == 5


@pytest.mark.parametrize("target", ["", "8.8.8.0/24", "home", "192.168.1.5/24", "0.0.0.0/0"])
def test_only_a_private_range_can_be_named(target):
    with pytest.raises(grants.GrantError):
        grants.give("scan", target, 1, 1)


def test_an_edited_file_gives_nothing_more_than_the_limits():
    grants.give("fix", "", 1, 1)
    far = int(grants.time.time()) + 10**7
    for row in ({"uses": 999, "until": far}, {"uses": True, "until": far}, {"uses": 2}, "yes", []):
        grants._file().write_text(json.dumps({"fix": row}))
        with pytest.raises(grants.GrantError):
            grants.spend("fix")
    grants._file().write_text("{broken")
    with pytest.raises(grants.GrantError, match="Couldn't read"):
        grants.spend("fix")
    assert grants.end() == 0 and grants.active() == {}


@pytest.fixture
def person(monkeypatch):
    asked = []
    monkeypatch.setattr(board, "known_agent", lambda: "")
    monkeypatch.setattr(grants_cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(
        grants_cli.probe, "person_refused", lambda question: asked.append(question) or ""
    )
    return asked


def test_a_person_gives_it_with_their_password(person, capsys):
    words = ["allow", "scan", "192.168.1.0/24", "--uses", "2", "--minutes", "30"]
    assert agent_cli.run_agent(words) == 0 and len(person) == 1
    assert "scan 192.168.1.0/24: 2 more" in capsys.readouterr().out
    assert agent_cli.run_agent(["allow", "off"]) == 0 and grants.active() == {}


def test_an_agent_or_a_wrong_password_gives_nothing(person, monkeypatch, capsys):
    monkeypatch.setattr(grants_cli.probe, "person_refused", lambda question: "No.")
    assert agent_cli.run_agent(["allow", "fix"]) == 1
    monkeypatch.setattr(board, "known_agent", lambda: "claude")
    monkeypatch.setattr(grants_cli.probe, "person_refused", lambda question: "")
    assert agent_cli.run_agent(["allow", "fix"]) == 1
    assert "Only a person" in capsys.readouterr().err and grants.active() == {}


def test_too_much_is_refused(person):
    for words in (["fix", "--uses", "21"], ["fix", "--minutes", "1441"], ["fix", "--uses", "0"]):
        assert agent_cli.run_agent(["allow", *words]) == 1
    assert person == [] and grants.active() == {}
