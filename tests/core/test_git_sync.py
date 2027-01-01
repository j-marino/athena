import subprocess

import pytest

from athena.core import git_sync


@pytest.mark.parametrize(
    "url",
    [
        "",
        " x",
        "a\nb",
        "-uevil",
        "--upload-pack=x",
        "ext::sh -c id",
        "fd::7",
        "ssh://-oProxyCommand=id/x",
        "ssh://user@-oProxyCommand=id/x",
        "ssh://-user@host/x",
        "ssh://%2DoProxyCommand=id/x",
        "user@-oProxyCommand=id:x",
    ],
)
def test_addresses_that_could_run_something_are_refused(url):
    with pytest.raises(git_sync.UnsafeRemote):
        git_sync.validate_remote_url(url)


@pytest.mark.parametrize(
    "url",
    ["ssh://git@host/~/lib.git", "git@github.com:me/lib.git", "https://x.org/a.git", "/srv/a.git"],
)
def test_ordinary_addresses_are_kept(url):
    assert git_sync.validate_remote_url(url) == url


def git(folder, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=folder,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repos(tmp_path):
    bare, work = tmp_path / "bare.git", tmp_path / "work"
    work.mkdir()
    git(tmp_path, "init", "--bare", str(bare))
    git(work, "init")
    git(work, "commit", "--allow-empty", "-m", "first")
    return bare, work


def test_only_a_real_bare_repository_counts(repos, tmp_path):
    bare, work = repos
    assert git_sync.is_local_bare_repo(bare)
    assert not git_sync.is_local_bare_repo(work)
    assert not git_sync.is_local_bare_repo(work / ".git")
    assert not git_sync.is_local_bare_repo(tmp_path / "none")


def test_file_transport_only_reaches_bare_repositories(repos):
    bare, work = repos
    push = ["push", str(bare), "HEAD:main"]
    assert git_sync.run_git(work, push).returncode != 0
    assert git_sync.run_git(work, push, allow_file_protocol=True).returncode == 0
    other = work.parent / "other"
    other.mkdir()
    git(other, "init")
    done = git_sync.run_git(work, ["fetch", str(other)], allow_file_protocol=True)
    assert done.returncode != 0 and "not allowed" in done.stderr


def test_the_arguments_and_environment_are_fixed(monkeypatch):
    argv = git_sync.command(["status"])
    for setting in (
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        "protocol.ext.allow=never",
        "protocol.file.allow=never",
    ):
        assert argv[argv.index(setting) - 1] == "-c"
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    env = git_sync._environment({"GIT_SSH_COMMAND": "evil"})
    assert "GIT_DIR" not in env and env["GIT_SSH_COMMAND"] == git_sync.SSH_COMMAND
    assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_CONFIG_NOSYSTEM"] == "1"


def test_hooks_do_not_run(repos):
    _bare, work = repos
    hook = work / ".git" / "hooks" / "pre-commit"
    hook.write_text(f"#!/bin/sh\ntouch {work}/ran\n")
    hook.chmod(0o755)
    args = ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "--allow-empty", "-m", "x"]
    assert git_sync.run_git(work, args).returncode == 0
    assert not (work / "ran").exists()


def test_the_first_commit_names_the_repository(repos, tmp_path):
    _bare, work = repos
    assert len(git_sync.repo_root_commit(work)) == 40
    assert git_sync.repo_root_commit(tmp_path) is None
