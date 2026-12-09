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


def trusting(_program):
    """Stands in for reading a program's file, for tests about something else."""
    return True


def plain_shell(aliases=None):
    return tips.Shell(aliases or {}, frozenset(), frozenset())


def commands(*rows):
    return [tips.Command(code, text) for code, text in rows]


def ingest(store, rows, aliases=None, day=DAY, ignored=frozenset(), shell=None):
    shell = shell or plain_shell(aliases)
    return tips.ingest(store, commands(*rows), shell, day, ignored, everything_installed)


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
    found = tips.find_tips(store, trusting)
    text = json.dumps(store) + json.dumps([tip.__dict__ for tip in found])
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
        ("grep -r -i word .", "grep -r -i <arg> <arg>"),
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
    [tip] = tips.find_tips(store, trusting)
    assert (
        tip.kind == "serious_time_save" and "grep -i is the same as grep --ignore-case" in tip.line
    )


def test_no_tip_for_a_short_form_you_already_use():
    rows = [(0, "grep --ignore-case a b")] * 20 + [(0, "grep -i a b")]
    assert tips.find_tips(ingest(tips.new_store(), rows), trusting) == []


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


# ---- The program check: a tip is only about a name that means the program


BASH_ALIASES = """\
alias grep='grep --color=auto'
alias gl='git log --oneline'
alias ls='ls -F --group-directories-first'
"""
ZSH_ALIASES = """\
alias -g G='| grep'
alias -g tar='bsdtar'
alias gl='git log --oneline'
alias run-help=man
"""
FISH_ALIASES = "alias gl 'git log --oneline'\nalias grep 'grep --color=auto'\n"


def test_a_colour_alias_still_means_the_program_but_others_do_not():
    shell = tips.parse_shell(BASH_ALIASES, "declare -f mkdir\ndeclare -fx rg\n")
    assert "grep" not in shell.shadowed
    assert {"ls", "gl", "mkdir", "rg"} <= shell.shadowed
    assert shell.aliases["gl"] == "git log --oneline" and shell.replaced == frozenset()


def test_a_global_alias_means_the_name_is_not_the_program():
    shell = tips.parse_shell(ZSH_ALIASES, "")
    assert {"G", "tar", "gl", "run-help"} <= shell.shadowed
    assert "tar" not in shell.aliases and "G" not in shell.aliases


def test_fish_aliases_are_read_and_its_own_wrappers_count_as_functions():
    shell = tips.parse_shell(FISH_ALIASES, "gl\ngrep\nls\nll\n")
    assert shell.aliases == {"gl": "git log --oneline", "grep": "grep --color=auto"}
    # fish makes every alias a function, which isn't an alias being replaced.
    assert shell.replaced == frozenset()
    assert "grep" not in shell.shadowed and {"gl", "ls", "ll"} <= shell.shadowed


def test_an_alias_hidden_by_a_function_of_the_same_name_is_unsure():
    shell = tips.parse_shell("alias gl='git log --oneline'\n", "gl\n")
    assert shell.replaced == {"gl"}
    store = ingest(tips.new_store(), [(0, "git log --oneline")] * 20, shell=shell)
    assert store["missed_alias"] == {}


def test_a_shortening_is_not_learned_when_the_name_is_a_function():
    """The owner's case: grep was a function running ugrep, which rejects some GNU flags."""
    shell = tips.parse_shell("", "grep\n")
    store = ingest(tips.new_store(), [(0, "grep --ignore-case a b")] * 40, shell=shell)
    assert store["synonym"] == {} and tips.find_tips(store, trusting) == []
    assert store["shadowed"]["grep"] and store["shapes"]


def test_a_missed_flag_is_not_learned_for_an_alias_function_or_builtin():
    for shell, program in [
        (tips.parse_shell("alias mkdir='mkdir -v'\n", ""), "mkdir"),
        (tips.parse_shell("", "declare -f mkdir\n"), "mkdir"),
        (plain_shell(), "kill"),
    ]:
        store = ingest(tips.new_store(), retry(program=program) * 3, shell=shell)
        assert store["missed_flag"] == {}, program


def test_a_terminal_whose_names_are_unknown_teaches_nothing_but_shapes():
    rows = retry() * 3 + [(0, "grep --ignore-case a b")] * 40
    store = tips.ingest(
        tips.new_store(), commands(*rows), None, DAY, installed=everything_installed
    )
    assert store["shapes"] and not store["missed_flag"] and not store["synonym"]


def test_a_tip_is_refused_while_its_program_was_recently_shadowed():
    store = ingest(tips.new_store(), [(0, "grep --ignore-case a b")] * 40)
    assert tips.find_tips(store, trusting)
    ingest(store, [], shell=tips.parse_shell("", "grep\n"))
    assert tips.find_tips(store, trusting) == []
    tips.prune(store, DAY + timedelta(weeks=tips.RETAIN_WEEKS + 1))
    assert store["shadowed"] == {}


def test_a_shortening_needs_the_program_the_manual_describes():
    store = ingest(tips.new_store(), [(0, "grep --ignore-case a b")] * 40)
    assert tips.find_tips(store, lambda _program: False) == []
    assert tips.find_tips(store, lambda program: program == "grep")


def test_an_alias_tip_is_refused_once_the_alias_is_gone_or_hidden():
    aliases = {"gl": "git log --oneline"}
    for later in [plain_shell(), tips.parse_shell("alias gl='git log --oneline'\n", "gl\n")]:
        store = ingest(tips.new_store(), [(0, "git log --oneline")] * 20, aliases)
        assert tips.find_tips(store, trusting)
        ingest(store, [], shell=later)
        assert tips.find_tips(store, trusting) == []


def test_an_alias_named_like_a_program_keeps_its_own_tip():
    """`gs` is ghostscript, but an alias tip about `gs` is about the alias."""
    shell = tips.parse_shell("alias gs='git status'\n", "")
    store = ingest(tips.new_store(), [(0, "git status")] * 20, shell=shell)
    [tip] = tips.find_tips(store, trusting)
    assert tip.kind == "missed_command" and store["shadowed"]["gs"]


def test_your_other_function_and_alias_names_are_never_kept():
    shell = tips.parse_shell(
        "alias acmevpn='ssh secret-host.example.invalid'\n",
        "deploy_acme_prod\nopen_payroll\n",
    )
    store = tips.ingest(
        tips.new_store(), commands((0, "ls -a")), shell, DAY, installed=lambda name: name == "ls"
    )
    text = json.dumps(store)
    for secret in ("acme", "payroll", "secret-host"):
        assert secret not in text


def fake_program(folder, name, content, mode=0o755):
    file = folder / name
    file.write_bytes(content)
    file.chmod(mode)
    return file


def test_a_program_is_known_by_reading_its_file(tmp_path):
    def which(name):
        file = tmp_path / name
        return str(file) if file.exists() else None

    gnu = b"\x7fELF" + b"\0" * 64 + b"GNU grep" + b"\0" * 64
    fake_program(tmp_path, "grep", gnu)
    assert tips.program_is("grep", which)
    fake_program(tmp_path, "grep", gnu + b"ugrep 7.0, compatible with GNU grep")
    assert not tips.program_is("grep", which)
    fake_program(tmp_path, "grep", b'#!/bin/sh\n# GNU grep\nexec ugrep "$@"\n')
    assert not tips.program_is("grep", which)
    fake_program(tmp_path, "grep", gnu, mode=0o644)
    assert not tips.program_is("grep", which)
    assert not tips.program_is("ugrep", which) and not tips.program_is("awk", which)


def test_another_tool_linked_to_the_name_is_not_the_program(tmp_path):
    other = fake_program(tmp_path, "ugrep", b"\x7fELF" + b"GNU grep")
    (tmp_path / "grep").symlink_to(other)
    assert not tips.program_is("grep", lambda name: str(tmp_path / name))


def test_a_program_is_never_run_to_identify_it(tmp_path, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("program_is started a process")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(os, "execv", refuse)
    marker = tmp_path / "ran"
    fake_program(tmp_path, "grep", f"#!/bin/sh\ntouch {marker}\n".encode())
    assert not tips.program_is("grep", lambda name: str(tmp_path / name))
    assert not marker.exists()


@pytest.mark.parametrize("program", sorted(tips.IDENTITIES))
def test_each_identity_matches_the_real_program_here(program):
    """On this machine the real programs are the GNU and upstream ones, so each must be known."""
    found = shutil.which(program, path="/usr/bin:/bin")
    if found is None:
        pytest.skip(f"{program} isn't installed")
    content = Path(os.path.realpath(found)).read_bytes()
    if any(refused in content for refused in tips.IDENTITIES[program].refuse):
        pytest.skip(f"{program} here is another implementation, so no tip is right")
    assert tips.program_is(program, lambda name: shutil.which(name, path="/usr/bin:/bin"))


def test_every_shortening_has_an_identity():
    for name, _long in tips.SYNONYMS:
        assert name.split()[0] in tips.IDENTITIES, name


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


def spool(pid, text, aliases="", functions=""):
    """A closed terminal's files. `functions=None` is a terminal that died without its exit hook."""
    folder = tips.spool_dir()
    folder.mkdir(mode=0o700, exist_ok=True)
    file = folder / f"session-{pid}"
    file.write_text(text)
    if aliases:
        (folder / f"aliases-{pid}").write_text(aliases)
    if functions is not None:
        (folder / f"functions-{pid}").write_text(functions)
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


def test_a_terminal_that_died_without_its_names_teaches_no_tips():
    turn_on()
    spool(999999999, "1\tmkdir a/b\n0\tmkdir -p a/b\n" * 3, functions=None)
    tips.session_end(str(os.getpid()), DAY)
    store = tips.load_store()
    assert store["commands"] == 6 and store["missed_flag"] == {}


def test_each_terminal_is_judged_by_its_own_names():
    turn_on()
    spool(999999998, "0\tgit log --oneline\n" * 20, aliases="alias gl='git log --oneline'\n")
    spool(999999999, "0\tgit log --oneline\n" * 20)
    tips.session_end(str(os.getpid()), DAY)
    store = tips.load_store()
    assert _sum(store["missed_alias"]["gl"]) == 20
    assert not list(tips.spool_dir().iterdir())


def _sum(weeks):
    return sum(weeks.values())


def test_a_function_list_that_is_a_link_makes_the_terminal_unknown(tmp_path):
    turn_on()
    spool(4242, "1\tmkdir a/b\n0\tmkdir -p a/b\n" * 3, functions=None)
    target = tmp_path / "elsewhere"
    target.write_text("")
    (tips.spool_dir() / "functions-4242").symlink_to(target)
    tips.session_end("4242", DAY)
    assert tips.load_store()["missed_flag"] == {}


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


DEFINE = {
    "zsh": ["alias gl='git log --oneline'", 'grep() { command grep "$@"; }'],
    "bash": ["alias gl='git log --oneline'", 'grep() { command grep "$@"; }'],
    "fish": ["alias gl 'git log --oneline'", "function grep; command grep $argv; end"],
}


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("close", ["exit", "hangup"])
def test_a_closing_terminal_says_which_names_are_its_own(shell, close, tmp_path):
    folder, _ended, _output = play_shell(shell, tmp_path, DEFINE[shell], close=close)
    [functions] = list(folder.glob("functions-*"))
    [aliases] = list(folder.glob("aliases-*"))
    names = tips.parse_shell(aliases.read_text(), functions.read_text())
    assert names.aliases.get("gl") == "git log --oneline"
    assert {"grep", "gl"} <= names.shadowed
    assert names.replaced == frozenset()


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


# ---- Level, pause, wrong tips and alternatives


def shapes_of(store, program, uses, flags):
    for flag in flags:
        store["shapes"][f"{program} {flag} <arg>"] = {"2026-W50": uses // len(flags)}
    return store


def test_skill_is_per_program():
    store = tips.new_store()
    shapes_of(store, "grep", 120, ["-i", "-v", "-n", "-r", "-c", "-o"])
    shapes_of(store, "tar", 30, ["-x"])
    assert tips.skill(store, "grep") == "fluent"
    assert tips.skill(store, "tar") == "regular"
    assert tips.skill(store, "awk") == "new"


def test_a_fluent_user_gets_no_basic_shortening_but_still_gets_missed_flags():
    store = ingest(tips.new_store(), [(0, "grep --ignore-case a b")] * 40 + retry() * 2)
    kinds = {tip.kind for tip in tips.find_tips(store, trusting)}
    assert kinds == {"serious_time_save", "missed_flag"}
    shapes_of(store, "grep", 200, ["-v", "-n", "-r", "-c", "-o", "-w"])
    assert [tip.kind for tip in tips.find_tips(store, trusting)] == ["missed_flag"]
    assert len(tips.find_tips(store, trusting, level="regular")) == 2
    plain = ingest(tips.new_store(), [(0, "grep --ignore-case a b")] * 40)
    assert tips.find_tips(plain, trusting, level="fluent") == []


def test_a_refused_tip_is_not_mistaken_for_one_you_acted_on():
    store = ready(ingest(tips.new_store(), [(0, "grep --ignore-case a b")] * 40))
    [tip] = tips.find_tips(store, trusting)
    now = tips._total(store["synonym"][tip.source[1]])
    store["tips"][tip.id] = {"shown": 1, "last_shown": DAY.isoformat(), "count_when_shown": now}
    ingest(store, [], shell=tips.parse_shell("", "grep\n"))
    assert tips.find_tips(store, trusting) == []
    tips.settle_outcomes(store, tips.candidate_tips(store))
    assert store["tips"][tip.id].get("outcome", "") == ""


def grep_folders(times):
    return ingest(tips.new_store(), [(0, "grep -r word .")] * times)


def test_an_alternative_is_offered_only_for_a_job_you_do_often():
    assert tips.find_alternatives(grep_folders(tips.MIN_ALTERNATIVE_USES - 1), trusting) == []
    [alternative] = tips.find_alternatives(grep_folders(tips.MIN_ALTERNATIVE_USES), trusting)
    assert "different tool" in alternative.line and "behaves differently" in alternative.why


def test_an_alternative_needs_the_real_tool_and_not_a_function():
    store = grep_folders(20)
    assert tips.find_alternatives(store, lambda _program: False) == []
    ingest(store, [], shell=tips.parse_shell("", "rg\n"))
    assert tips.find_alternatives(store, trusting) == []


def test_alternatives_are_never_tips():
    store = ready(grep_folders(50))
    assert tips.find_tips(store, trusting) == []


@pytest.mark.parametrize(
    "text, length",
    [("30m", timedelta(minutes=30)), ("2h", timedelta(hours=2)), ("3D", timedelta(days=3))],
)
def test_pause_lengths(text, length):
    assert tips.parse_length(text) == length


@pytest.mark.parametrize("text", ["", "0h", "h", "1w", "-1h", "1.5h", "1h; rm x", "99999h"])
def test_anything_else_is_not_a_pause_length(text):
    assert tips.parse_length(text) is None


def test_a_pause_ends_by_itself_and_is_capped():
    until = tips.pause(timedelta(hours=1), now=1000.0)
    assert until == 1000.0 + 3600
    assert tips.paused(now=1000.0 + 3599)
    assert not tips.paused(now=until) and not tips.pause_marker().exists()
    assert tips.pause(timedelta(days=400), now=0.0) == tips.MAX_PAUSE.total_seconds()


def test_an_unreadable_pause_is_removed():
    tips.pause_marker().parent.mkdir(parents=True, exist_ok=True)
    tips.pause_marker().write_text("soon")
    assert not tips.paused() and not tips.pause_marker().exists()


def test_a_wrong_tip_is_muted_and_kept_to_report_without_private_text():
    store = ingest(tips.new_store(), [(0, text) for text in PLANTED] * 30 + retry() * 2)
    for tip in tips.candidate_tips(store):
        assert tips.mark_wrong(tip.id, store, DAY) == tip
    mutes = tips.load_mutes()
    assert {entry["id"] for entry in mutes["wrong"]} <= set(mutes["tips"])
    assert any("mkdir failed" in entry["line"] for entry in mutes["wrong"])
    text = tips.mutes_file().read_text()
    for secret in SECRETS:
        assert secret not in text, secret


def test_marking_the_same_tip_wrong_twice_keeps_one_entry():
    store = ingest(tips.new_store(), retry() * 2)
    [tip] = tips.find_tips(store, trusting)
    tips.mark_wrong(tip.id, store, DAY)
    tips.mark_wrong(tip.id, store, DAY)
    assert len(tips.load_mutes()["wrong"]) == 1


def cli(*arguments):
    from typer.testing import CliRunner

    from athena.cli import build_app
    from athena.core.registry import discover

    return CliRunner().invoke(build_app(discover()), ["tips", *arguments])


def test_the_cli_pauses_and_resumes():
    turn_on()
    paused = cli("pause", "2h")
    assert paused.exit_code == 0 and "Paused until" in paused.stdout and tips.paused()
    assert "Paused" in cli().stdout
    assert cli("resume").exit_code == 0 and not tips.paused()
    assert cli("pause", "soon").exit_code == 2 and not tips.paused()


def test_the_cli_sets_and_shows_a_level():
    assert cli("level", "fluent").exit_code == 0 and tips.load_mutes()["level"] == "fluent"
    assert "Level: fluent" in cli("level").stdout
    assert cli("level", "expert").exit_code == 2
    assert cli("level", "auto").exit_code == 0 and tips.load_mutes()["level"] == ""


def test_the_cli_marks_and_lists_wrong_tips():
    assert "No tips marked wrong" in cli("wrong").stdout
    tips.save_store(ingest(tips.new_store(), retry() * 2))
    [tip] = tips.find_tips(tips.load_store(), trusting)
    assert cli("wrong", tip.id).exit_code == 0
    listed = cli("wrong").stdout
    assert tip.id in listed and "mkdir failed" in listed
    assert "Nothing worth mentioning" in cli().stdout


def test_the_cli_shows_alternatives_only_when_asked(monkeypatch):
    monkeypatch.setattr(tips, "program_is", trusting)
    tips.save_store(grep_folders(50))
    assert "ripgrep" not in cli().stdout
    shown = cli("--alternatives").stdout
    assert "ripgrep" in shown and "Different tools, with different behaviour" in shown


PAUSE_ENDS = {"future": 4102444800, "past": 1000}


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("when", sorted(PAUSE_ENDS))
def test_a_pause_stops_the_hook_writing(shell, when, tmp_path):
    (tmp_path / "config" / "athena").mkdir(parents=True)
    (tmp_path / "config" / "athena" / "tips-pause").write_text(f"{PAUSE_ENDS[when]}\n")
    folder, _ended, _output = play_shell(shell, tmp_path, ["true while-paused"], close="exit")
    files = list(folder.glob("session-*"))
    written = bool(files) and "while-paused" in files[0].read_text()
    # fish has no clock, so it waits for Athena to remove a pause that has ended.
    assert written == (when == "past" and shell != "fish")
