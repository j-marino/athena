"""Applying fixes: only Athena's own, only from the list, only when allowed, and always checked."""

import json
import stat
import subprocess
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.contract import Action, Check, Finding, Report
from athena.core import board, fix_cli, fixes, grants, parts
from athena.core.registry import discover
from athena.safety import apply, probe

runner = CliRunner()
HIDE = ("bluetoothctl", "discoverable", "off")
SHOW = ("bluetoothctl", "discoverable", "on")
STOP = ("sudo", "systemctl", "disable", "--now", "cups.service")
START = ("sudo", "systemctl", "enable", "--now", "cups.service")


def finding(rule, *actions, subject="x"):
    return Finding(rule, subject, "t", "medium", "certain", "b", f"{rule} title", "d", (), actions)


class Machine:
    """A made-up machine: what it has wrong, and what each command run changes."""

    def __init__(self):
        self.wrong = {
            "small": finding("t.small", Action("hide", "Hide it", HIDE, "user_change", undo=SHOW)),
            "big": finding(
                "t.big", Action("stop", "Stop", STOP, "system_change", True, undo=START)
            ),
        }
        self.ran, self.exit, self.works, self.checks = [], 0, True, ("ran", "ran")

    def fix_report(self):
        checks = tuple(Check(f"t.{n}", s) for n, s in enumerate(self.checks))
        return Report("t", "t", "ok", {}, (), checks, tuple(self.wrong.values()))

    def run(self, words, **options):
        assert options.get("shell") is None
        self.ran.append(tuple(words))
        if self.works and not self.exit:
            self.wrong.pop("small" if "bluetoothctl" in words[0] else "big", None)
        return SimpleNamespace(returncode=self.exit, stdout=b"said \x1b[2Jthis")


@pytest.fixture
def machine(monkeypatch):
    made = Machine()
    monkeypatch.setattr(parts, "providers_by_part", lambda kind: [("t", made)])
    monkeypatch.setattr(apply.subprocess, "run", made.run)
    monkeypatch.setattr(probe, "system_program", lambda name: f"/usr/bin/{name}")
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    return made


@pytest.fixture
def person(monkeypatch):
    monkeypatch.setattr(fix_cli, "_person", lambda: True)


@pytest.fixture
def agent(monkeypatch):
    monkeypatch.setattr(fix_cli, "_person", lambda: False)


def cli(*words, **options):
    return runner.invoke(build_app(discover(), "fix"), ["fix", *words], **options)


def test_a_person_sees_it_agrees_and_it_is_checked_and_undone(machine, person):
    shown = cli()
    assert (
        "athena fix t.big:" in shown.output and "sudo systemctl disable --now cups" in shown.output
    )
    assert machine.ran == []
    said = cli("t.big", input="yes\n")
    assert said.exit_code == 0 and "it's gone" in said.output and "To undo: sudo" in said.output
    assert machine.ran == [("/usr/bin/sudo", "-k", "--", "/usr/bin/systemctl", *STOP[2:])]
    assert stat.S_IMODE(fixes._file().stat().st_mode) == 0o600
    row = fixes.history()[0]
    assert row["result"] == fixes.FIXED and "title" not in json.dumps(row)
    assert cli("undo", input="yes\n").exit_code == 0
    assert machine.ran[-1] == ("/usr/bin/sudo", "-k", "--", "/usr/bin/systemctl", *START[2:])
    assert "nothing to undo" in cli("undo", input="yes\n").stderr


@pytest.mark.parametrize("answer", ["", "y\n", "no\n", "YES\n"])
def test_anything_but_yes_changes_nothing(machine, person, answer):
    assert cli("t.big", input=answer).exit_code != 0
    assert machine.ran == [] and fixes.history() == []


def test_an_agent_needs_a_grant_and_gets_only_small_fixes(machine, agent):
    refused = cli("t.small")
    assert refused.exit_code == 1 and "athena agent allow fix" in refused.stderr
    grants.give("fix", "", 2, 60)
    assert "Only a person" in cli("t.big").stderr
    assert machine.ran == [] and grants.active()["fix"][0] == 2  # A refusal costs nothing.
    assert cli("t.small").exit_code == 0
    assert machine.ran == [("/usr/bin/bluetoothctl", "discoverable", "off")]
    assert cli("undo").exit_code == 0
    assert (
        "athena agent allow" in cli("undo", "1").stderr
        or "can't be undone" in cli("undo", "1").stderr
    )
    assert len(machine.ran) == 2


def test_a_fix_without_an_undo_is_never_small(machine, agent):
    machine.wrong = {"small": finding("t.small", Action("hide", "Hide", HIDE, "user_change"))}
    grants.give("fix", "", 2, 60)
    assert "Only a person" in cli("t.small").stderr and machine.ran == []


def test_it_only_says_fixed_when_every_check_ran_again(machine, person, monkeypatch):
    machine.works = False
    assert "still sees the problem" in cli("t.small", input="yes\n").output
    machine.works = True
    real = machine.run

    def run(words, **options):
        machine.checks = ("ran", "failed")
        return real(words, **options)

    monkeypatch.setattr(apply.subprocess, "run", run)
    assert "can't say it's fixed" in " ".join(cli("t.small", input="yes\n").output.split())


def test_a_failed_command_is_said_and_cleaned(machine, person):
    machine.exit = 4
    said = cli("t.small", input="yes\n")
    assert said.exit_code == 1 and "exit 4" in said.output and "\x1b" not in said.output
    assert fixes.history()[0]["result"] == fixes.FAILED


def test_steps_of_a_longer_job_are_never_offered_alone(machine, person):
    edit = Action("edit", "Edit it", ("sudoedit", "/etc/x.conf"), "system_change", True)
    again = Action("again", "Restart", ("sudo", "systemctl", "restart", "x"), "system_change", True)
    guard = Action(
        "on", "6. Turn it on", ("sudo", "systemctl", "enable", "--now", "usbguard"), "system_change"
    )
    off = Action("off", "Or turn it off", STOP, "system_change", True, undo=START)
    machine.wrong = {"a": finding("t.a", edit, again, off), "b": finding("t.b", guard)}
    assert [fix.action.id for fix in fixes.look().fixes()] == ["off"]
    assert fixes.look().by_hand() == 1
    machine.wrong = {"a": finding("t.a", again)}  # With nothing to edit first, it's a fix.
    assert [fix.action.id for fix in fixes.look().fixes()] == ["again"]


def test_a_name_has_to_mean_one_thing(machine, person):
    assert "There's no fix" in cli("t.none", input="yes\n").stderr
    machine.wrong["other"] = finding("t.big", Action("s", "S", STOP, "system_change"), subject="y")
    assert "Name one" in cli("t.big", input="yes\n").stderr
    two = (Action("a", "A", HIDE, "user_change"), Action("b", "B", SHOW, "user_change"))
    machine.wrong = {"two": finding("t.two", *two)}
    assert "--action" in cli("t.two", input="yes\n").stderr
    assert cli("t.two", "--action", "b", input="yes\n").exit_code == 0
    assert machine.ran == [("/usr/bin/bluetoothctl", "discoverable", "on")]


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "sudo rm -rf /",
        "sh -c true",
        "sudo systemctl disable --now",
        "sudo systemctl disable --now --root=/x",
        "sudo systemctl disable --now a;b",
        "sudo systemctl disable --now ../x.service",
        "sudo systemctl edit cups",
        "sudo dnf upgrade -y",
        "sudo dnf install ./evil.rpm",
        "sudo dnf install https://x.test/a.rpm",
        "sudo apt install -y x",
        "sudo journalctl --vacuum-size=0",
        "sudo journalctl --vacuum-size=5M --root=/x",
        "bluetoothctl discoverable off extra",
        "nmcli connection down Home",
        "/tmp/bluetoothctl discoverable off",
        "sudo -s",
        "sudoedit /etc/passwd",
    ],
)
def test_what_is_not_on_the_list_never_runs(machine, command):
    with pytest.raises(apply.NotAllowed):
        apply.run(tuple(command.split()), person=True)
    assert machine.ran == []


def test_it_will_not_cut_off_the_ssh_connection_in_use(machine, monkeypatch):
    stop = ("sudo", "systemctl", "disable", "--now", "sshd.service")
    monkeypatch.setenv("SSH_CONNECTION", "1 2 3 4")
    with pytest.raises(apply.NotAllowed, match="cut you off"):
        apply.run(stop, person=True)
    assert machine.ran == [] and not apply.cuts_connection(STOP)
    monkeypatch.delenv("SSH_CONNECTION")
    assert apply.run(stop, person=True).exit_code == 0


def test_an_edited_record_cannot_add_a_command(machine, person):
    fixes._file().parent.mkdir(parents=True, exist_ok=True)
    bad = {"n": 1, "argv": ["x"], "undo": ["sudo", "rm", "-rf", "/"]}
    fixes._file().write_text(json.dumps(bad) + "\n{broken\n[1]\n")
    assert "nothing to undo" in cli("undo", input="yes\n").stderr and machine.ran == []


def test_programs_come_from_the_system_and_a_slow_one_is_stopped(machine, monkeypatch, tmp_path):
    monkeypatch.undo()
    planted = tmp_path / "rfkill"
    planted.write_text("#!/bin/sh\ntouch planted\n")
    planted.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert str(tmp_path) not in (probe.system_program("rfkill") or "")

    def slow(*_args, **_options):
        raise subprocess.TimeoutExpired("x", 1)

    monkeypatch.setattr(probe, "system_program", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(apply.subprocess, "run", slow)
    assert apply.run(HIDE, person=False).exit_code is None


def test_an_agent_is_never_taken_for_a_person(monkeypatch):
    monkeypatch.setattr(fix_cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(fix_cli.sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(board, "known_agent", lambda: "claude")
    assert not fix_cli._person()
