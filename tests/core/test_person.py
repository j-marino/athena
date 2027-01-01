"""Knowing a person agreed: only the sudo password counts, and the sudo asked is the real one."""

import os
import stat

import pytest

from athena.safety import probe


@pytest.fixture
def sudo(tmp_path, monkeypatch):
    """A stand-in for sudo. `free` and `asked` are its exit codes without and with a password."""

    def make(free: int, asked: int):
        fake = tmp_path / "sudo"
        log = tmp_path / "log"
        fake.write_text(
            f'#!/bin/sh\necho "$*" >> {log}\ncase "$*" in *-n*) exit {free};; esac\nexit {asked}\n'
        )
        fake.chmod(0o755)
        monkeypatch.setattr(probe, "_sudo", lambda: str(fake))
        return log

    return make


def test_only_the_password_agrees(sudo):
    log = sudo(free=1, asked=0)
    assert probe.person_refused("Add 50%? ") == ""
    # An earlier password never counts, and a % can't change the question.
    assert log.read_text().splitlines() == ["-k -n -v", "-k -v -p Add 50%%? "]
    sudo(free=1, asked=1)
    assert probe.person_refused("Scan? ") == probe.NOT_AGREED


def test_a_sudo_that_asks_for_nothing_proves_nothing(sudo):
    log = sudo(free=0, asked=0)
    assert probe.person_refused("Scan? ") == probe.NO_PASSWORD
    assert "-p" not in log.read_text()


def test_a_planted_sudo_is_not_used(tmp_path, monkeypatch):
    planted = tmp_path / "sudo"
    planted.write_text("#!/bin/sh\nexit 0\n")
    planted.chmod(0o4755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    assert probe.person_refused("Scan? ") == probe.NO_SUDO  # Never looked for on PATH.
    monkeypatch.setattr(probe, "_SUDO", (str(planted),))
    if planted.stat().st_uid != 0:
        assert planted.stat().st_mode & stat.S_ISUID
        assert probe.person_refused("Scan? ") == probe.NO_SUDO  # It isn't root's.
