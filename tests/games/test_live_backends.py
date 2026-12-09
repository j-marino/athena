"""Real containers and a real Kubernetes API, driven through a real terminal, as a learner would.

These need the downloads, so they only run with ATHENA_GAMES_DOWNLOADS pointing at a folder that
has them, from `athena games get docker` and `athena games get kubernetes`. Everything else is in
temporary folders, and your own podman store and Docker are never used.
"""

import os
import pty
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest

from athena.tools.games import downloads, lab, levels, progress

needs_downloads = pytest.mark.skipif(
    not os.environ.get(downloads.OVERRIDE), reason=f"needs {downloads.OVERRIDE}"
)


class Terminal:
    def __init__(self, *arguments):
        self.pid, self.master = pty.fork()
        if self.pid == 0:
            code = f"import sys; sys.argv = ['athena', *{list(arguments)!r}]; "
            code += "from athena.cli import app; app()"
            os.execv(sys.executable, [sys.executable, "-c", code])
        self.seen = ""

    def wait_for(self, text, seconds=60):
        end = time.monotonic() + seconds
        while text not in self.seen:
            assert time.monotonic() < end, f"Never saw {text!r} in:\n{self.seen[-1500:]}"
            if select.select([self.master], [], [], 0.2)[0]:
                try:
                    self.seen += os.read(self.master, 65536).decode("utf-8", "replace")
                except OSError:
                    break

    def type(self, text):
        os.write(self.master, text.encode())

    def finish(self):
        end = time.monotonic() + 30
        while time.monotonic() < end:
            if select.select([self.master], [], [], 0.2)[0]:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    break
                if not data:
                    break
                self.seen += data.decode("utf-8", "replace")
        os.close(self.master)
        return os.waitstatus_to_exitcode(os.waitpid(self.pid, 0)[1])


def _running_athena_scopes() -> list[str]:
    runtime = f"/run/user/{os.getuid()}"
    done = subprocess.run(
        ["systemctl", "--user", "list-units", "--no-legend", "athena-games-podman-*"],
        env={"PATH": os.environ["PATH"], "XDG_RUNTIME_DIR": runtime},
        capture_output=True,
        text=True,
    )
    return done.stdout.splitlines()


def _real_store_time() -> float | None:
    """When your real podman store last changed. These tests must never change it."""
    real = Path(f"/home/{os.environ.get('USER', '')}/.local/share/containers/storage")
    return real.stat().st_mtime if real.exists() else None


@needs_downloads
def test_a_docker_level_in_a_real_terminal_leaves_nothing_behind():
    before = _real_store_time()
    terminal = Terminal("games", "play", "docker/first-run")
    terminal.wait_for("first-run] ~ $")
    assert "really podman" in terminal.seen
    terminal.type("docker run alpine cat /etc/alpine-release\n")
    terminal.wait_for("3.23")
    terminal.type("docker run -v /etc:/x alpine true\n")
    terminal.wait_for("inside this level")
    terminal.type("game answer 9.9\n")
    terminal.wait_for("That's not the version")
    release = "3.23"
    terminal.type(f"game answer {release}\n")
    terminal.wait_for("Solved: Run a container")
    terminal.type("exit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]
    assert progress.is_solved("docker/first-run")
    assert _running_athena_scopes() == []
    assert _real_store_time() == before


@needs_downloads
def test_coming_back_to_a_docker_level_keeps_containers_and_reset_clears_them():
    level = levels.get("docker/first-run")
    terminal = Terminal("games", "play", level.id)
    terminal.wait_for("first-run] ~ $")
    terminal.type("docker run --name kept -d alpine sleep 100\n")
    terminal.wait_for("first-run] ~ $ ", 20)
    terminal.type("exit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]
    assert _running_athena_scopes() == []

    terminal = Terminal("games", "play", level.id)
    terminal.wait_for("first-run] ~ $")
    terminal.type("docker ps -a --format 'found={{.Names}}/{{.State}}'\n")
    terminal.wait_for("found=kept/exited")
    terminal.type("exit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]

    lab.forget(level)
    assert not lab.run_dir(level).exists()


@needs_downloads
def test_a_kubernetes_level_in_a_real_terminal_and_coming_back_to_it():
    level = levels.get("kubernetes/first-look")
    terminal = Terminal("games", "play", level.id)
    terminal.wait_for("no real containers")
    terminal.wait_for("first-look] ~ $", 90)
    terminal.type("kubectl create configmap kept --from-literal=a=b\n")
    terminal.wait_for("configmap/kept created", 30)
    terminal.type("exit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]

    # What you made is still there, and the level's own start wasn't done a second time.
    terminal = Terminal("games", "play", level.id)
    terminal.wait_for("first-look] ~ $", 90)
    terminal.type("kubectl get configmap kept -o name\n")
    terminal.wait_for("configmap/kept", 30)
    terminal.type("kubectl run web --image=x; echo run-said-$?\n")
    terminal.wait_for("run-said-1", 30)
    terminal.type("game answer worker-9\n")
    terminal.wait_for("That isn't the node", 30)
    terminal.type("exit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]
    lab.forget(level)
