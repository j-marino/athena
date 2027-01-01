"""Saying why the sandbox can't run, by trying the shell recipes really use."""

import pytest

from athena.core import sandbox


@pytest.fixture
def bwrap(tmp_path, monkeypatch):
    """A stand-in for bwrap that runs this script."""
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setattr(sandbox, "_USERNS_LIMITS", {})
    sandbox.problem.cache_clear()
    yield lambda script: (
        (tmp_path / "bwrap").write_text(f"#!/bin/sh\n{script}\n"),
        (tmp_path / "bwrap").chmod(0o755),
    )
    sandbox.problem.cache_clear()


def test_no_bash_is_a_problem_even_if_other_programs_run(bwrap):
    bwrap('case "$*" in *bash*) echo "bwrap: execvp bash: No such file" >&2; exit 1;; esac')
    assert "no bash" in sandbox.problem() and not sandbox.available()


def test_a_blocked_sandbox_is_not_called_missing(bwrap, tmp_path, monkeypatch):
    bwrap('echo "bwrap: setting up uid map: Permission denied" >&2; exit 1')
    assert "is installed" in sandbox.problem() and "uid map" in sandbox.problem()
    limit = tmp_path / "limit"
    limit.write_text("1\n")
    monkeypatch.setattr(sandbox, "_USERNS_LIMITS", {str(limit): ("1", "AppArmor stops it.")})
    sandbox.problem.cache_clear()
    assert "AppArmor stops it." in sandbox.problem() and "install it" not in sandbox.problem()


def test_missing_and_working(bwrap, tmp_path, monkeypatch):
    bwrap("exit 0")
    assert sandbox.problem() == "" and sandbox.available()
    sandbox.problem.cache_clear()
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert "isn't installed" in sandbox.problem()
