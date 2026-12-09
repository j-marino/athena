"""The lab keeps your real files and git config out of reach."""

import json
import os
import pty
import pwd
import select
import subprocess
import sys
import time

import pytest

from athena.core import sandbox
from athena.tools.games import lab, levels, play, progress

pytestmark = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
LEVEL = levels.get("git/wrong-branch")


def inside(tmp_path, script):
    lab.build(LEVEL, tmp_path)
    return lab.run_commands(LEVEL, [script], tmp_path)


def test_your_home_config_and_network_are_not_there(tmp_path):
    secret = os.path.expanduser("~/.gitconfig")
    script = f"""
test -e /home/. && ls /home | grep . && echo found-people
test -e {secret} && echo found-home
test -e /run/user && echo found-run
echo "HOME=$HOME"
git config --global user.name
(exec 3<>/dev/tcp/1.1.1.1/53) 2>/dev/null && echo connected
"""
    output = inside(tmp_path, script).output
    assert "found-" not in output and "connected" not in output
    assert "HOME=/lab" in output and "Sam Learner" in output


def test_setup_and_solutions_see_one_plain_user_and_not_yours(tmp_path):
    # A setup script that asks who it is, as ssh-keygen does for a key's comment, must not learn
    # your real username, and must not see the other accounts on this system.
    real = pwd.getpwuid(os.getuid()).pw_name
    output = inside(tmp_path, "id -un; cat /etc/passwd /etc/group").output
    assert output.split()[0] == "learner"
    assert real == "learner" or real not in output
    assert "root:" not in output


def test_nothing_outside_the_level_can_be_written(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("safe")
    done = inside(tmp_path, f"echo changed > {outside}; touch /usr/x; echo ok")
    assert outside.read_text() == "safe"
    assert not os.path.exists("/usr/x") and "ok" in done.output


def test_a_check_cannot_change_the_lab_or_run_a_repositorys_program(tmp_path):
    marker = "/lab/ran-by-check"
    script = (
        f"printf '#!/bin/sh\\ntouch {marker}\\n' > /lab/evil.sh; chmod +x /lab/evil.sh; "
        "git config core.fsmonitor /lab/evil.sh"
    )
    inside(tmp_path, script)
    assert not lab.solved(LEVEL, tmp_path)
    assert not (lab.lab_dir(LEVEL, tmp_path) / "ran-by-check").exists()


def test_clearing_never_follows_a_link_out_of_the_level(tmp_path):
    keep = tmp_path.parent / f"keep-{tmp_path.name}"
    keep.mkdir()
    (keep / "precious.txt").write_text("mine")
    # A learner's link and an unreadable folder, both of which a careless delete would trip on.
    inside(tmp_path, f"ln -s {keep} /lab/link; mkdir -p /lab/locked/x; chmod 000 /lab/locked")
    os.symlink(keep, lab.lab_dir(LEVEL, tmp_path) / "real-link")
    lab.forget(LEVEL, tmp_path)
    assert (keep / "precious.txt").read_text() == "mine"
    assert not lab.run_dir(LEVEL, tmp_path).exists()


def test_a_folder_that_is_not_empty_is_refused(tmp_path):
    lab.build(LEVEL, tmp_path)
    with pytest.raises(lab.LabError):
        lab.build(LEVEL, tmp_path)


def test_a_solve_records_progress_but_never_commands(tmp_path):
    lab.build(LEVEL, tmp_path)
    session = play.Play(LEVEL, tmp_path)
    assert session.handle("ran 1 git status") == ""
    lab.run_commands(LEVEL, LEVEL.solutions[0]["run"], tmp_path)
    reply = session.handle("ran 2 git reset --hard HEAD~1")
    assert "Solved" in reply and "--hard also throw away" in reply
    saved = progress.progress_file().read_text()
    assert "reset" not in saved and json.loads(saved)["levels"][LEVEL.id]["hints"] == 0
    assert (progress.progress_file().stat().st_mode & 0o777) == 0o600


def test_only_known_requests_do_anything(tmp_path):
    lab.build(LEVEL, tmp_path)
    session = play.Play(LEVEL, tmp_path)
    assert session.handle("rm -rf /") == ""
    assert session.handle("game launch-missiles").startswith("Try:")
    assert session.handle("ran notanumber x") == ""
    assert session.commands == []


def test_hints_go_one_at_a_time_and_stop_at_the_last(tmp_path):
    session = play.Play(LEVEL, tmp_path)
    first = session.handle("game hint")
    assert first.startswith("Hint 1 of 3")
    session.handle("game hint")
    assert session.handle("game hint").startswith("Hint 3 of 3")
    assert session.handle("game hint").startswith("Hint 3 of 3")
    assert session.hints_used == 3


def test_reset_starts_the_level_again(tmp_path):
    lab.build(LEVEL, tmp_path)
    lab.run_commands(LEVEL, LEVEL.solutions[0]["run"], tmp_path)
    assert lab.solved(LEVEL, tmp_path)
    assert "again" in play.Play(LEVEL, tmp_path).handle("game reset")
    assert not lab.solved(LEVEL, tmp_path)


class Terminal:
    """A real terminal driving the real command, as a learner would."""

    def __init__(self, *arguments):
        self.pid, self.master = pty.fork()
        if self.pid == 0:
            code = f"import sys; sys.argv = ['athena', *{list(arguments)!r}]; "
            code += "from athena.cli import app; app()"
            os.execv(sys.executable, [sys.executable, "-c", code])
        self.seen = ""

    def wait_for(self, text, seconds=20):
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
        """Read until the program ends, as a terminal would, and return its exit code."""
        end = time.monotonic() + 20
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


def test_playing_a_level_end_to_end_in_a_real_terminal():
    terminal = Terminal("games", "play", "git/wrong-branch")
    terminal.wait_for("wrong-branch] ~/shop (main) $")
    terminal.type("game hint\n")
    terminal.wait_for("Hint 1 of 3")
    terminal.type("git branch feature/login\n")
    terminal.type("game check\n")
    terminal.wait_for("main still has the login commit")
    terminal.type("git reset --hard HEAD~1\n")
    terminal.wait_for("Solved: Move a commit")
    terminal.wait_for("(Enter: more.")
    assert "--hard also throw away" not in terminal.seen
    for _block in range(3):
        terminal.type("\r")
        time.sleep(0.3)
    terminal.wait_for("--hard also throw away")
    terminal.type("exit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]
    assert progress.is_solved("git/wrong-branch")
    assert "Ctrl" not in terminal.seen


@pytest.mark.xdist_group("stress")
def test_after_a_fork_bomb_you_can_still_leave_at_once():
    """The machine is safe either way. The shell must also take 'exit' without starting anything."""
    terminal = Terminal("games", "play", "git/first-commit")
    terminal.wait_for("first-commit] ~/shop (main) $")
    terminal.type("b() { b | b & }; b 2>/dev/null\n")
    time.sleep(1.5)
    started = time.monotonic()
    terminal.type("exit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]
    assert time.monotonic() - started < 10


def test_the_prompt_shows_the_branch_without_starting_a_program():
    terminal = Terminal("games", "play", "git/wrong-branch")
    terminal.wait_for("wrong-branch] ~/shop (main) $")
    terminal.type("git switch -q -c other\n")
    terminal.wait_for("wrong-branch] ~/shop (other) $")
    terminal.type("cd /tmp\n")
    terminal.wait_for("wrong-branch] /tmp $")
    terminal.type("exit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]


def test_ctrl_c_stays_in_the_level_and_work_is_kept():
    terminal = Terminal("games", "play", "git/first-commit")
    terminal.wait_for("first-commit] ~/shop (main) $")
    terminal.type("sleep 30\n")
    time.sleep(0.5)
    terminal.type("\x03")
    terminal.type("echo still-here\n")
    terminal.wait_for("still-here\r\n")
    terminal.type("touch mine.txt\nexit\n")
    assert terminal.finish() == 0, terminal.seen[-800:]
    run = lab.lab_dir(levels.get("git/first-commit"))
    assert (run / "shop" / "mine.txt").exists()
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from athena.cli import app; "
            "sys.argv = ['athena', 'games', 'reset', 'git/first-commit']; app()",
        ],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0 and not run.exists()
