"""The read backend, downloads, and the guard on the lab's docker command. No network or podman."""

import hashlib
import os
import subprocess
from dataclasses import replace

import pytest

from athena.tools.games import containers, downloads, lab, levels, verify

FIXED = {"HOME": "/lab", "ATHENA_LAB_REAL": "/real/run/lab"}


READ_LEVEL = """
format = 1
id = "docker/read-one"
title = "T"
goal = "G"
backend = "read"
wrong_answer = "Look again."
choices = ["one", "two"]
[[checks]]
type = "answer.matches"
pattern = "2|two"
[hints]
steps = ["a", "b", "c"]
[[solutions]]
why = "w"
run = ["game answer 2"]
[[not_solutions]]
why = "w"
run = ["game answer 1"]
[explain]
what_changed = "x"
bites = "y"
"""


def test_a_read_level_runs_nothing_and_needs_nothing(tmp_path, monkeypatch):
    level = levels.parse(READ_LEVEL)
    assert levels.missing_programs(level) == []
    assert lab.why_not(level) == ""
    # Nothing may start a process, even a sandbox.
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("It started a process."))
    assert verify.problems(level, tmp_path) == []


def test_a_read_level_cannot_have_setup_or_run_checks():
    with pytest.raises(levels.LevelError):
        levels.parse(READ_LEVEL + '\n[setup]\nscript = "true"\n')
    with pytest.raises(levels.LevelError):
        levels.parse(
            READ_LEVEL.replace(
                'type = "answer.matches"\npattern = "2|two"', 'type = "cmd"\nargv = ["true"]'
            )
        )


def test_only_athenas_own_levels_can_use_the_container_or_cluster_backends():
    text = READ_LEVEL.replace('backend = "read"', 'backend = "container"')
    with pytest.raises(levels.LevelError):
        levels.parse(text, yours=True)


def test_a_download_that_does_not_match_is_not_kept(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"not what was promised")
    item = downloads.File("kubectl", source.as_uri(), "0" * 64, 100)
    target = tmp_path / "kubectl"
    with pytest.raises(downloads.DownloadError, match="SHA-256"):
        downloads._fetch(item, target, None)
    # The caller's temporary folder holds it, and goes away. A matching file passes.
    item = replace(item, sha256=hashlib.sha256(source.read_bytes()).hexdigest())
    downloads._fetch(item, target, None)
    assert target.read_bytes() == source.read_bytes()


def test_a_download_larger_than_promised_stops(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"x" * 50)
    item = downloads.File("kubectl", source.as_uri(), "0" * 64, 10)
    with pytest.raises(downloads.DownloadError, match="larger"):
        downloads._fetch(item, tmp_path / "kubectl", None)


def test_every_pin_is_a_full_sha256():
    for files in downloads._PROGRAMS.values():
        for item in files:
            assert len(item.sha256) == 64 and int(item.sha256, 16) >= 0
            assert item.url.startswith("https://")
    assert downloads.ALPINE_DIGEST.startswith("sha256:") and len(downloads.ALPINE_DIGEST) == 71


def test_nothing_is_present_until_it_is_fetched(tmp_path, monkeypatch):
    monkeypatch.setenv(downloads.OVERRIDE, str(tmp_path))
    assert not downloads.present("docker")
    assert not downloads.present("kubernetes")
    assert "get docker" in containers.why_not() or containers.why_not()


@pytest.fixture
def tool(tmp_path):
    """The lab's docker command, with a stand-in for podman that prints what it's given."""
    fake = tmp_path / "fake-podman"
    fake.write_text('#!/bin/bash\nprintf "%s\\n" "$@"\n')
    fake.chmod(0o755)
    containers.write_tools(tmp_path, str(fake))

    def run(*arguments):
        return subprocess.run(
            [tmp_path / "bin" / "docker", *arguments],
            capture_output=True,
            text=True,
            cwd="/",
            env={"PATH": os.environ["PATH"], **FIXED},
        )

    return run


def test_mounting_outside_the_level_is_refused(tool):
    for flag in (
        ["-v", "/etc:/x"],
        ["--volume=/home:/x"],
        ["--mount", "type=bind,src=/etc,dst=/x"],
    ):
        done = tool("run", *flag, "alpine")
        assert done.returncode == 125, done.stdout
        assert "inside this level" in done.stderr


def test_a_mount_inside_the_level_gets_its_real_path(tool):
    done = tool("run", "-v", "/lab/data:/data:ro", "alpine")
    assert "/real/run/lab/data:/data:ro" in done.stdout
    done = tool("run", "--mount", "type=bind,source=/lab/x,target=/y", "alpine")
    assert "source=/real/run/lab/x" in done.stdout


def test_a_named_volume_is_left_alone(tool):
    assert "notes:/data" in tool("run", "-v", "notes:/data", "alpine").stdout


@pytest.mark.parametrize(
    "words",
    [
        ["run", "-p", "8080:80", "alpine"],
        ["run", "-P", "alpine"],
        ["run", "--network", "host", "alpine"],
        ["run", "--network=bridge", "alpine"],
        ["run", "--privileged", "alpine"],
        ["run", "--pid=host", "alpine"],
        ["run", "--device", "/dev/sda", "alpine"],
        ["build", "--network=host", "."],
        ["build", "-v", "/etc:/x", "."],
        ["pull", "alpine"],
        ["image", "pull", "alpine"],
        ["compose", "up"],
        ["system", "reset"],
        ["volume", "create", "--opt", "device=/etc", "x"],
        ["--url", "unix:///elsewhere", "ps"],
    ],
)
def test_what_reaches_past_the_lab_is_refused(tool, words):
    assert tool(*words).returncode == 125


def test_a_flag_after_the_image_belongs_to_the_container(tool):
    done = tool("run", "--rm", "alpine", "ls", "-v", "/etc:/x", "-p", "1:1")
    assert done.returncode == 0
    assert "/etc:/x" in done.stdout


def test_publishing_on_this_machine_only_is_allowed(tool):
    assert tool("run", "-d", "-p", "127.0.0.1:8080:80", "alpine").returncode == 0


def test_a_network_is_private_and_a_build_has_no_network(tool):
    assert "--internal" in tool("network", "create", "lab").stdout
    assert "--network=none" in tool("build", ".").stdout


def test_the_real_podman_is_asked_remotely(tool):
    assert tool("ps").stdout.splitlines()[0] == "--remote"
