"""The netlab backend: a real private network, seen only from inside the level."""

import os
import pty
import select
import shutil
import sys
import time

import pytest

from athena.core import sandbox
from athena.tools.games import lab, levels, netlab, play, verify

pytestmark = pytest.mark.skipif(
    not (sandbox.available() and netlab.available()), reason="needs bubblewrap and user namespaces"
)

# Two hops away, with the laptop missing its route: this is a real network, not a stand-in.
TOPOLOGY = """
lab_host router
lab_host web
lab_wire laptop 10.1.0.1/24 router 10.1.0.2/24
lab_wire router 10.2.0.1/24 web 10.2.0.2/24
lab_on web ip route add default via 10.2.0.1
lab_on router sysctl -qw net.ipv4.ip_forward=1
mkdir -p /tmp/www
echo hello-from-web > /tmp/www/index.html
lab_service web web python3 -m http.server 8000 --bind 10.2.0.2 --directory /tmp/www
lab_wait_port web 8000
"""


def network_level() -> levels.Level:
    return levels.parse(
        f"""
format = 1
id = "test/route"
title = "T"
goal = "G"
backend = "netlab"
needs = ["python3", "curl", "ss"]
[setup]
boot = '''{TOPOLOGY}'''
[[checks]]
type = "net.http"
url = "http://10.2.0.2:8000/"
status = 200
contains = "hello-from-web"
[[feedback]]
when = {{ type = "live.script", script = "ip route | grep -q 10.2.0.0" }}
says = "That route went in, but the page still doesn't load."
[hints]
steps = ["a", "b", "c"]
[[solutions]]
why = "Tell the laptop where to send it."
run = ["ip route add 10.2.0.0/24 via 10.1.0.2"]
[[not_solutions]]
why = "The wrong next hop goes nowhere."
run = ["ip route add 10.2.0.0/24 via 10.1.0.9"]
expect_says = "still doesn't load"
[explain]
what_changed = "x"
bites = "y"
"""
    )


def answer_level() -> levels.Level:
    return levels.parse(
        """
format = 1
id = "test/port"
title = "T"
goal = "G"
backend = "netlab"
needs = ["python3", "ss"]
[setup]
boot = '''
port=$((20000 + RANDOM % 20000))
lab_service laptop api python3 -m http.server "$port" --bind 127.0.0.1
lab_wait_port laptop "$port"
'''
[[checks]]
type = "live.script"
answer = true
script = 'ss -ltnH "sport = :$1" | grep -q LISTEN'
[hints]
steps = ["a", "b", "c"]
[[solutions]]
why = "Ask what's listening."
run = ["game answer \\"$(ss -ltnH | awk '{print $4}' | cut -d: -f2 | head -1)\\""]
[[not_solutions]]
why = "Guessing."
run = ["game answer 1"]
[explain]
what_changed = "x"
bites = "y"
"""
    )


def test_a_network_level_is_real_from_start_to_finish(tmp_path):
    assert verify.problems(network_level(), tmp_path) == []


def test_a_port_that_is_different_each_time_can_be_found_and_answered(tmp_path):
    assert verify.problems(answer_level(), tmp_path) == []


def test_there_is_no_way_out_to_the_real_network(tmp_path):
    level = network_level()
    with lab.attempt(level, tmp_path) as fresh:
        script = """
ip -o route
ip -br link
(exec 3<>/dev/tcp/1.1.1.1/53) 2>/dev/null && echo connected
ip link | grep -c "^[0-9]"
"""
        output = fresh.run([script]).output
    assert "connected" not in output
    assert "default" not in output.split("to-router")[0]
    host_links = set(os.listdir("/sys/class/net")) - {"lo"}
    assert not any(name in output for name in host_links if len(name) > 3)


def test_no_real_powers_and_the_right_user(tmp_path):
    level = network_level()
    with lab.attempt(level, tmp_path) as fresh:
        output = fresh.run(
            ["id -un; touch /usr/x 2>&1 | grep -c Read-only; nsenter -t 1 -m true 2>&1 | wc -l"]
        ).output.split()
    assert output[0] == "learner"
    assert output[1] == "1"


def test_nothing_is_left_running_after_the_lab_stops(tmp_path):
    level = network_level()
    with lab.attempt(level, tmp_path) as fresh:
        marker = f"marker-{tmp_path.name}"
        fresh.run([f"(exec -a {marker} sleep 300) </dev/null >/dev/null 2>&1 &"])
    time.sleep(0.3)
    assert marker not in " ".join(_all_process_names())


def _all_process_names():
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open(f"/proc/{entry}/cmdline", "rb") as file:
                    yield file.read().decode("utf-8", "replace")
            except OSError:
                continue


def test_a_stopped_helper_only_fails_the_check(tmp_path):
    level = network_level()
    with lab.attempt(level, tmp_path) as fresh:
        fresh.world.process.kill()
        fresh.world.process.wait()
        done = fresh.world.call(["true"], timeout=1)
        assert done.exit_code is None and fresh.world.channel.broken
        assert not fresh.solved()


def test_a_boot_script_that_fails_is_reported(tmp_path):
    bad = levels.parse(
        """
format = 1
id = "test/bad"
title = "T"
goal = "G"
backend = "netlab"
[setup]
boot = "false"
[[checks]]
type = "net.listening"
port = 80
[hints]
steps = ["a", "b", "c"]
[[solutions]]
why = "x"
run = ["true"]
[explain]
what_changed = "x"
bites = "y"
"""
    )
    assert any("didn't start" in problem for problem in verify.problems(bad, tmp_path))


def test_a_lab_cannot_read_what_only_checks_can(tmp_path):
    secret_level = levels.parse(
        """
format = 1
id = "test/secret"
title = "T"
goal = "G"
[setup]
script = 'echo the-answer > "$ATHENA_SECRET/answer"'
[[checks]]
type = "answer"
[hints]
steps = ["a", "b", "c"]
[[solutions]]
why = "x"
run = ["game answer the-answer"]
[explain]
what_changed = "x"
bites = "y"
"""
    )
    with lab.attempt(secret_level, tmp_path) as fresh:
        output = fresh.run(
            [f"cat {sandbox.LAB_SECRET_DIR}/answer 2>&1; ls /athena-secret 2>&1"]
        ).output
        assert "the-answer" not in output
        assert not fresh.solved()
        fresh.run(["game answer wrong"])
        assert not fresh.solved()
        fresh.run(["game answer the-answer"])
        assert fresh.solved()
    assert verify.problems(secret_level, tmp_path) == []


@pytest.mark.skipif(shutil.which("python3") is None, reason="needs python3")
def test_playing_a_network_level_in_a_real_terminal(tmp_path, monkeypatch):
    """The shell, job control, live checks and the restarting reset, with a person's keys."""
    level = network_level()
    monkeypatch.setattr(levels, "get", lambda _name: level)
    monkeypatch.setattr(levels, "next_after", lambda _level: None)
    monkeypatch.setattr(levels, "position", lambda _level: (1, 1))
    pid, master = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm"
        # pytest has its own stand-ins for these, and a level needs the real terminal.
        sys.stdin, sys.stdout = os.fdopen(0), os.fdopen(1, "w", buffering=1)
        try:
            play.play_levels(level, root=tmp_path)
        finally:
            os._exit(0)
    seen = ""

    def wait_for(text, seconds=20):
        nonlocal seen
        end = time.monotonic() + seconds
        while text not in seen:
            assert time.monotonic() < end, f"Never saw {text!r} in:\n{seen[-1500:]}"
            if select.select([master], [], [], 0.2)[0]:
                seen += os.read(master, 65536).decode("utf-8", "replace")

    try:
        wait_for("route] ~ $")
        os.write(master, b"sleep 30\n")
        time.sleep(0.4)
        os.write(master, b"\x03")
        os.write(master, b"echo job-control-$((1 + 1))\n")
        wait_for("job-control-2")
        os.write(master, b"game check\n")
        wait_for("0 of 1 conditions")
        os.write(master, b"ip route add 10.2.0.0/24 via 10.1.0.9\n")
        wait_for("still doesn't load")
        os.write(master, b"game reset\n")
        wait_for("Starting this level again")
        seen = ""  # The lab restarts, so anything typed before its prompt would be lost.
        wait_for("route] ~ $")
        os.write(master, b"echo routes=$(ip route | grep -c 10.2.0.0)\n")
        wait_for("routes=0")
        os.write(master, b"ip route add 10.2.0.0/24 via 10.1.0.2\n")
        wait_for("Solved: T")
        os.write(master, b"exit\n")
        try:
            while os.read(master, 65536):
                pass
        except OSError:
            pass  # The level ended and closed the terminal.
    finally:
        os.close(master)
        os.waitpid(pid, 0)
    # A solved run is removed once you leave it.
    assert not lab.run_dir(level, tmp_path).exists()


def test_user_namespaces_being_refused_is_noticed(monkeypatch):
    netlab.available.cache_clear()
    monkeypatch.setattr(netlab, "UNSHARE", ["false"])
    assert not netlab.available()
    netlab.available.cache_clear()
