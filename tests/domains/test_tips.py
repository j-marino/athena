import json
import os
import pty
import select
import shutil
import subprocess
import time
from datetime import date, timedelta
from pathlib import Path

import pytest

from athena.core import terminal
from athena.domains.shell import tips

DAY = date(2026, 12, 9)


def everything_installed(_name):
    return True


def commands(*rows):
    return [tips.Command(code, text) for code, text in rows]


def ingest(store, rows, aliases=None, day=DAY, ignored=frozenset()):
    return tips.ingest(store, commands(*rows), aliases or {}, day, ignored, everything_installed)


def ready(store):
    """A store past the quiet period, so only the tip's own rules decide."""
    store["commands"] = tips.QUIET_COMMANDS
    store["first_day"] = (DAY - timedelta(days=30)).isoformat()
    return store


# ---- Nothing private is kept


PLANTED = [
    "mysql -pHUNTER2SECRET prod",
    "curl -H 'Authorization: Bearer PLANTEDTOKEN' https://corp.example.invalid/private",
    "tar -xzf /home/sam/client-acme-backup.tgz",
    "ssh sam@secret-host.example.invalid",
    "export API_KEY=PLANTEDKEY",
    "./deploy-acme.sh --env=production-eu",
    "cp ~/payroll.xlsx /mnt/usb/payroll.xlsx",
    "git commit -m 'fix the acme contract'",
    "grep --ignore-case acme-secret-term notes.txt",
]
SECRETS = [
    "HUNTER2SECRET",
    "PLANTEDTOKEN",
    "corp.example",
    "client-acme",
    "secret-host",
    "PLANTEDKEY",
    "deploy-acme",
    "payroll",
    "acme",
    "production-eu",
    "notes.txt",
    "/home/sam",
]


def test_no_private_text_reaches_the_store_or_its_tips():
    store = tips.new_store()
    rows = [(0, text) for text in PLANTED] * 30
    ingest(store, rows, {"gg": "git"})
    text = json.dumps(store) + json.dumps([tip.__dict__ for tip in tips.find_tips(store)])
    for secret in SECRETS:
        assert secret not in text, secret


@pytest.mark.parametrize(
    "typed, shape",
    [
        ("tar -xzf /home/sam/backup.tgz", "tar <flag> <arg>"),
        ("tar -x -f backup.tgz", "tar -x -f <arg>"),
        ("mysql -pSecret123 prod", "mysql <flag> <arg>"),
        ("git log --oneline -n 5", "git log --oneline <flag> <arg>"),
        ("FOO=bar make", "<complex>"),
        ("echo $(cat secret)", "<complex>"),
        ("cat a | grep b", "<complex>"),
        ("sudo tar -x", "tar -x"),
        ("curl --header=x https://a.invalid", "curl <flag> <arg>"),
    ],
)
def test_shapes_keep_only_what_is_known(typed, shape):
    assert tips.shape_of(typed, everything_installed) == shape


def test_a_program_that_is_not_installed_is_not_named():
    assert tips.shape_of("./deploy-acme.sh --x", lambda _name: False) == "<unknown>"


def test_stored_counts_are_by_week_not_by_time():
    store = ingest(tips.new_store(), [(0, "ls -a")])
    assert store["shapes"]["ls -a"] == {"2026-W50": 1}


def test_old_counts_are_forgotten():
    store = ingest(tips.new_store(), [(0, "ls -a")], day=DAY - timedelta(weeks=20))
    tips.prune(store, DAY)
    assert store["shapes"] == {}


def test_a_program_you_ignore_is_not_recorded_at_all():
    store = ingest(tips.new_store(), [(0, "ssh -v host")], ignored=frozenset({"ssh"}))
    assert store["commands"] == 0 and store["shapes"] == {}


# ---- Only serious tips


def retry(flag="-p", program="mkdir", arg="a/b"):
    return [(1, f"{program} {arg}"), (0, f"{program} {flag} {arg}")]


def test_a_flag_that_fixes_a_failure_is_noticed_only_when_it_repeats():
    store = ingest(tips.new_store(), retry())
    assert tips.find_tips(store) == []
    ingest(store, retry())
    [tip] = tips.find_tips(store)
    assert tip.kind == "missed_flag" and "mkdir failed, then worked with -p, 2 times" in tip.line


@pytest.mark.parametrize(
    "rows",
    [
        [(1, "mkdir a"), (0, "mkdir -p b")],
        [(0, "mkdir a"), (0, "mkdir -p a")],
        [(1, "mkdir a"), (1, "mkdir -p a")],
        [(1, "mkdir a"), (0, "rmdir -p a")],
        [(1, "mkdir a"), (0, "mkdir a -p x")],
        [(1, "mkdir a"), (0, "mkdir --pass=word a")],
        [(1, "mkdir a"), (0, "mkdir -pSecret a")],
    ],
)
def test_anything_else_is_not_a_missed_flag(rows):
    assert ingest(tips.new_store(), rows * 3)["missed_flag"] == {}


def test_an_alias_is_only_mentioned_when_you_often_type_it_out():
    aliases = {"gl": "git log --oneline"}
    rows = [(0, "git log --oneline")] * (tips.MIN_ALIAS_USES - 1)
    store = ingest(tips.new_store(), rows, aliases)
    assert tips.find_tips(store) == []
    ingest(store, [(0, "git log --oneline -n 5")], aliases)
    [tip] = tips.find_tips(store)
    assert tip.kind == "missed_command" and "gl" in tip.line


def test_what_an_alias_does_is_never_kept():
    aliases = {"work": "ssh secret-client-host"}
    store = ingest(tips.new_store(), [(0, "ssh secret-client-host")] * 20, aliases)
    [tip] = tips.find_tips(store)
    assert "secret-client" not in json.dumps(store) + tip.line and store["missed_alias"]["work"]


def test_using_your_alias_is_not_counted_as_missing_it():
    aliases = {"gl": "git log --oneline"}
    store = ingest(tips.new_store(), [(0, "gl")] * 20, aliases)
    assert store["missed_alias"] == {} and store["used_alias"]["gl"]


def test_a_longer_command_with_the_same_start_only_matches_on_whole_words():
    aliases = {"gs": "git status"}
    store = ingest(tips.new_store(), [(0, "git statusx")] * 20, aliases)
    assert store["missed_alias"] == {}


def test_failed_commands_do_not_count_as_uses():
    aliases = {"gl": "git log --oneline"}
    assert ingest(tips.new_store(), [(1, "git log --oneline")] * 20, aliases)["missed_alias"] == {}


def test_small_savings_stay_silent():
    store = ingest(tips.new_store(), [(0, "grep --ignore-case a b")] * 10)
    assert tips.find_tips(store) == []


def test_a_serious_saving_is_mentioned():
    store = ingest(tips.new_store(), [(0, "grep --ignore-case a b")] * 20)
    [tip] = tips.find_tips(store)
    assert (
        tip.kind == "serious_time_save" and "grep -i is the same as grep --ignore-case" in tip.line
    )


def test_no_tip_for_a_short_form_you_already_use():
    rows = [(0, "grep --ignore-case a b")] * 20 + [(0, "grep -i a b")]
    assert tips.find_tips(ingest(tips.new_store(), rows)) == []


def test_an_empty_store_says_nothing():
    assert tips.find_tips(tips.new_store()) == []


@pytest.mark.parametrize("key, short", sorted(tips.SYNONYMS.items()))
def test_each_shortening_is_in_the_programs_own_documentation(key, short):
    name, long_form = key
    page = name.replace(" ", "-")
    if shutil.which("man") is None or shutil.which(name.split()[0]) is None:
        pytest.skip("needs the program and its manual")
    done = subprocess.run(["man", "-P", "cat", page], capture_output=True, text=True, timeout=30)
    if done.returncode != 0:
        pytest.skip("no manual page here")
    rows = [line.replace("‐", "-") for line in done.stdout.splitlines()]
    together = [line for line in rows if short in line and long_form in line]
    assert together, f"{name}: {short} and {long_form} aren't on one line of its manual"


# ---- Not annoying


def flag_tip(store):
    ingest(store, retry() + retry())
    return tips.find_tips(store)


def test_nothing_during_the_quiet_period():
    store = tips.new_store()
    found = flag_tip(store)
    assert tips.choose_passive(store, found, DAY, frozenset()) is None
    store["commands"] = tips.QUIET_COMMANDS
    store["first_day"] = DAY.isoformat()
    assert tips.choose_passive(store, found, DAY, frozenset()) is None


def test_a_tip_can_appear_after_the_quiet_period():
    store = ready(tips.new_store())
    found = flag_tip(store)
    assert tips.choose_passive(store, found, DAY, frozenset()) == found[0]


def test_a_muted_tip_stays_muted():
    store = ready(tips.new_store())
    found = flag_tip(store)
    assert tips.choose_passive(store, found, DAY, frozenset({found[0].id})) is None


def test_there_is_a_gap_after_any_tip():
    store = ready(tips.new_store())
    found = flag_tip(store)
    store["last_shown"] = (DAY - timedelta(days=1)).isoformat()
    assert tips.choose_passive(store, found, DAY, frozenset()) is None
    store["last_shown"] = (DAY - timedelta(days=tips.MIN_GAP_DAYS)).isoformat()
    assert tips.choose_passive(store, found, DAY, frozenset()) == found[0]


def test_the_gap_doubles_after_being_ignored():
    store = ready(tips.new_store())
    found = flag_tip(store)
    store["ignored_in_a_row"] = 2
    store["last_shown"] = (DAY - timedelta(days=5)).isoformat()
    assert tips.choose_passive(store, found, DAY, frozenset()) is None
    store["last_shown"] = (DAY - timedelta(days=12)).isoformat()
    assert tips.choose_passive(store, found, DAY, frozenset()) == found[0]


def test_passive_tips_stop_after_three_ignored():
    store = ready(tips.new_store())
    found = flag_tip(store)
    store["ignored_in_a_row"] = tips.STOP_AFTER_IGNORED
    assert tips.choose_passive(store, found, DAY, frozenset()) is None


def test_the_same_tip_only_appears_twice_ever():
    store = ready(tips.new_store())
    found = flag_tip(store)
    store["tips"][found[0].id] = {"shown": tips.MAX_TIMES_SHOWN, "last_shown": "2026-01-01"}
    assert tips.choose_passive(store, found, DAY, frozenset()) is None


def test_no_more_than_two_a_week():
    store = ready(tips.new_store())
    found = flag_tip(store)
    today = DAY.isoformat()
    store["tips"] = {"x": {"shown": 1, "last_shown": today}, "y": {"shown": 1, "last_shown": today}}
    assert tips.choose_passive(store, found, DAY, frozenset()) is None


def test_a_tip_you_acted_on_retires():
    store = ready(tips.new_store())
    found = flag_tip(store)
    store["tips"][found[0].id] = {"shown": 1, "last_shown": "2026-01-01", "outcome": ""}
    tips.settle_outcomes(store, [])
    assert store["tips"][found[0].id]["outcome"] == "acted" and store["ignored_in_a_row"] == 0


def test_a_tip_you_ignored_counts_against_showing_more():
    store = ready(tips.new_store())
    [tip] = flag_tip(store)
    store["tips"][tip.id] = {"shown": 1, "last_shown": DAY.isoformat(), "count_when_shown": 2}
    ingest(store, retry() * tips.IGNORED_AFTER_USES)
    tips.settle_outcomes(store, tips.find_tips(store))
    assert store["tips"][tip.id]["outcome"] == "ignored" and store["ignored_in_a_row"] == 1


def test_the_passive_line_is_one_line_with_a_way_to_mute_it():
    store = ready(tips.new_store())
    [tip] = flag_tip(store)
    line = tips.line_for(tip)
    assert "\n" not in line and f"athena tips mute {tip.id}" in line and len(line) <= 200


# ---- Closing a terminal


def spool(pid, text, aliases=""):
    folder = tips.spool_dir()
    folder.mkdir(mode=0o700, exist_ok=True)
    file = folder / f"session-{pid}"
    file.write_text(text)
    if aliases:
        (folder / f"aliases-{pid}").write_text(aliases)
    return file


def turn_on():
    tips.on_marker().parent.mkdir(parents=True, exist_ok=True)
    tips.on_marker().touch()


def test_closing_a_terminal_learns_then_deletes_the_commands():
    turn_on()
    file = spool(4242, "1\tmkdir a/b\n0\tmkdir -p a/b\n")
    assert tips.session_end("4242", DAY) == 1
    assert not file.exists()
    assert "mkdir -p" in tips.load_store()["missed_flag"]
    assert (tips.store_file().stat().st_mode & 0o777) == 0o600


def test_with_tips_off_nothing_is_learned_and_commands_are_still_deleted():
    file = spool(4242, "1\tmkdir a/b\n0\tmkdir -p a/b\n")
    assert tips.session_end("4242", DAY) == 0
    assert not file.exists() and not tips.store_file().exists()


def test_a_terminal_that_died_is_collected_by_the_next_one():
    turn_on()
    file = spool(999999999, "0\tls -a\n")
    tips.session_end(str(os.getpid()), DAY)
    assert not file.exists() and tips.load_store()["commands"] == 1


def test_another_open_terminals_commands_are_left_alone():
    turn_on()
    file = spool(os.getppid(), "0\tls -a\n")
    tips.session_end("4242", DAY)
    assert file.exists()


def test_a_link_in_place_of_a_spool_is_not_followed(tmp_path):
    turn_on()
    target = tmp_path / "private.txt"
    target.write_text("0\tcat my-secret-file\n")
    folder = tips.spool_dir()
    folder.mkdir(mode=0o700)
    (folder / "session-4242").symlink_to(target)
    tips.session_end("4242", DAY)
    assert "secret" not in json.dumps(tips.load_store())


def test_the_quiet_setting_prepares_no_line():
    turn_on()
    store = ready(tips.new_store())
    tips.save_store(store)
    tips.quiet_marker().touch()
    spool(4242, "1\tmkdir a/b\n0\tmkdir -p a/b\n" * 2)
    tips.session_end("4242", DAY)
    assert not tips.next_tip_file().exists()


def test_a_tip_is_prepared_for_the_next_terminal():
    turn_on()
    tips.save_store(ready(tips.new_store()))
    spool(4242, "1\tmkdir a/b\n0\tmkdir -p a/b\n" * 2)
    tips.session_end("4242", DAY)
    assert "mkdir failed" in tips.next_tip_file().read_text()


def test_forgetting_works_and_mutes_survive():
    turn_on()
    spool(4242, "0\tls -a\n0\tgrep -i x\n")
    tips.session_end("4242", DAY)
    assert tips.forget_shape("ls -a") and "ls -a" not in tips.load_store()["shapes"]
    assert tips.forget_program("grep") >= 1 and "grep -i" not in tips.load_store()["shapes"]
    mutes = {"tips": ["abcd"], "programs": []}
    tips.save_mutes(mutes)
    tips.forget_all()
    assert not tips.store_file().exists() and tips.load_mutes() == mutes


# ---- The real shells


SHELLS = [shell for shell in ("zsh", "bash", "fish") if shutil.which(shell)]


def play_shell(shell, tmp_path, commands_to_type, close="hangup"):
    """A real interactive shell with the real hook, closed the way a window closes."""
    home = tmp_path / "home"
    config = tmp_path / "config"
    runtime = tmp_path / "runtime"
    data = tmp_path / "data"
    fake = tmp_path / "bin"
    for folder in (home, config / "athena", runtime, data, fake):
        folder.mkdir(parents=True, exist_ok=True)
    (config / "athena" / "tips-on").touch()
    runtime.chmod(0o700)
    hook = tmp_path / f"hook.{shell}"
    hook.write_text(terminal.hook(shell))
    athena = fake / "athena"
    ended = tmp_path / "ended"
    athena.write_text(f'#!/bin/sh\necho "$@" >> {ended}\n')
    athena.chmod(0o755)
    env = {
        "PATH": f"{fake}:/usr/bin:/bin",
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(config),
        "XDG_RUNTIME_DIR": str(runtime),
        "XDG_DATA_HOME": str(data),
        "TERM": "xterm",
    }
    arguments = {
        "zsh": ["zsh", "-f", "-i"],
        "bash": ["bash", "--norc", "--noprofile", "-i"],
        "fish": ["fish", "--no-config", "-i"],
    }[shell]
    pid, master = pty.fork()
    if pid == 0:
        os.execve(shutil.which(shell), arguments, env)

    def drain(seconds):
        end = time.monotonic() + seconds
        seen = b""
        while time.monotonic() < end:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    seen += os.read(master, 65536)
                except OSError:
                    break
                # fish asks what the terminal is, and waits for the reply a real one would give.
                if b"\x1b[0c" in seen:
                    os.write(master, b"\x1b[?62c")
                    seen = seen.replace(b"\x1b[0c", b"")
        return seen

    drain(2.5 if shell == "fish" else 1.0)
    os.write(master, f"source {hook}\r".encode())
    drain(0.7)
    output = b""
    for text in commands_to_type:
        os.write(master, f"{text}\r".encode())
        output += drain(0.7)
    if close == "exit":
        os.write(master, b"exit\r")
        drain(0.5)
    os.close(master)  # Closing the window: the shell gets a hangup.
    for _ in range(50):
        finished, _status = os.waitpid(pid, os.WNOHANG)
        if finished:
            break
        time.sleep(0.1)
    time.sleep(0.5)
    return runtime / "athena-tips", ended, output


@pytest.mark.parametrize("shell", SHELLS)
def test_commands_are_written_for_this_terminal_alone_and_privately(shell, tmp_path):
    folder, _ended, _output = play_shell(shell, tmp_path, ["true one", "false two"], close="exit")
    [file] = list(folder.glob("session-*"))
    lines = file.read_text().splitlines()
    assert "0\ttrue one" in lines
    assert "1\tfalse two" in lines
    assert (folder.stat().st_mode & 0o777) == 0o700


@pytest.mark.parametrize("shell", SHELLS)
def test_secrets_and_commands_with_a_leading_space_are_not_written(shell, tmp_path):
    folder, _ended, _output = play_shell(
        shell, tmp_path, ["true keep", "true --password=x", "true my-token", " true hidden"], "exit"
    )
    [file] = list(folder.glob("session-*"))
    text = file.read_text()
    assert (
        "keep" in text and "password" not in text and "token" not in text and "hidden" not in text
    )


@pytest.mark.parametrize("shell", SHELLS)
def test_typing_exit_tells_athena(shell, tmp_path):
    _folder, ended, _output = play_shell(shell, tmp_path, ["true one"], close="exit")
    assert ended.exists() and ended.read_text().startswith("tips session-end ")


@pytest.mark.parametrize("shell", SHELLS)
def test_closing_the_window_tells_athena(shell, tmp_path):
    """The plan's first question: does an exit hook really run when a terminal window closes?"""
    _folder, ended, _output = play_shell(shell, tmp_path, ["true one"], close="hangup")
    assert ended.exists(), f"{shell} didn't run its exit hook on hangup"


@pytest.mark.parametrize("shell", SHELLS)
def test_with_tips_off_the_hook_writes_nothing(shell, tmp_path):
    (tmp_path / "config" / "athena").mkdir(parents=True)
    home = tmp_path
    hook = home / f"hook.{shell}"
    hook.write_text(terminal.hook(shell))
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_RUNTIME_DIR": str(runtime),
    }
    functions = {"zsh": "_athena_precmd", "bash": "_athena_prompt", "fish": "true"}[shell]
    script = {
        "zsh": f"source {hook}; _athena_cmd='true x'; {functions}; exit 0",
        "bash": f"source {hook}; {functions}; exit 0",
        "fish": f"source {hook}; exit 0",
    }[shell]
    subprocess.run([shell, "-c", script], env=env, capture_output=True, timeout=20, check=False)
    assert not (runtime / "athena-tips").exists()


def test_the_cli_turns_it_on_and_off():
    from typer.testing import CliRunner

    from athena.cli import build_app
    from athena.core.registry import discover

    runner = CliRunner()
    app = build_app(discover())
    declined = runner.invoke(app, ["tips", "on"], input="n\n")
    assert "never kept" in declined.stdout and not tips.enabled()
    assert runner.invoke(app, ["tips", "on", "--yes"]).exit_code == 0 and tips.enabled()
    assert "Nothing worth mentioning" in runner.invoke(app, ["tips"]).stdout
    assert runner.invoke(app, ["tips", "off", "--purge"]).exit_code == 0 and not tips.enabled()


def test_the_docs_say_what_the_hook_really_does():
    for shell in terminal.SHELLS:
        assert "If you've turned on tips" in terminal.hook(shell)
    assert Path(tips.__file__).read_text().count("No AI") >= 1
