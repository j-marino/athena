import json
import shutil

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.shell import commands
from athena.safety import probe

runner = CliRunner()
TAR = """\
NAME
       tar - an archiving utility

OPTIONS
       -x, --extract, --get
              Extract files from an archive.  Arguments are optional.

       -C, --directory=DIR
              Change to DIR before performing any operations.

       --stat[=<width>]
              Generate a diffstat.  By default it fits.

       -q     Quiet, do not write anything to standard output.

       -m     --stat

       -z, --gzip
              Filter the archive through gzip.
       -z, --other
              Something quite different from that.
"""


def test_options_are_read_from_a_manuals_layout():
    found = commands.parse_manual(TAR)
    assert found["-x"] == "extract files from an archive"
    assert found["--extract"] == found["--get"] == found["-x"]
    assert found["--directory"].startswith("change to DIR")
    assert found["--stat"] == "generate a diffstat"


def test_a_sentence_wrapped_under_a_flag_is_not_taken_for_its_meaning():
    """Found on the real ssh manual, where -v came out as 'crease the verbosity'."""
    text = """\
     -v      Verbose mode.  Causes ssh to print messages. Multiple -v options in-
             crease the verbosity.
     -q is what some programs mention in prose, and not an option.
             It says something else entirely.
"""
    found = commands.parse_manual(text)
    assert found["-v"] == "verbose mode"
    assert "-q" not in found


def test_conflicting_or_empty_descriptions_give_nothing():
    found = commands.parse_manual(TAR)
    assert "-z" not in found, "Two different meanings means no answer."
    assert "-m" not in found


def test_the_summary_comes_from_name():
    assert commands._summary(TAR) == "an archiving utility"


def fake_manual(_name):
    return TAR


def test_notes_win_over_the_manual():
    [stage] = commands.explain("tar -x a.tar", fake_manual)
    assert [(f.flag, f.source) for f in stage.flags] == [("-x", "notes")]


def test_flags_without_notes_come_from_the_manual():
    [stage] = commands.explain("tool --extract a", fake_manual)
    assert [(f.flag, f.source) for f in stage.flags] == [("--extract", "manual")]


def test_unknown_flags_are_said_to_be_unknown_not_guessed():
    [stage] = commands.explain("tool --made-up -k", fake_manual)
    assert stage.flags == () and stage.unknown == ("--made-up", "-k")


def test_a_cluster_is_only_split_when_notes_say_it_works_that_way():
    [stage] = commands.explain("tar -xf a", fake_manual)
    assert [f.flag for f in stage.flags] == ["-x", "-f"]
    [other] = commands.explain("tool -xq a", fake_manual)
    assert other.unknown == ("-xq",)


def test_each_part_of_a_pipeline_is_explained():
    stages = commands.explain("cat a | grep -i b", fake_manual)
    assert [stage.program for stage in stages] == ["cat", "grep"]


@pytest.mark.parametrize("hostile", ["./evil -x", "../../etc/shadow -x", "/bin/sh -c x"])
def test_a_path_is_never_handed_to_man(hostile):
    seen = []
    commands.explain(hostile, lambda name: seen.append(name) or "")
    assert seen == []


def test_the_manual_reader_refuses_anything_but_a_bare_name():
    for bad in ("./x", "/etc/passwd", "-P", "a b", ""):
        assert probe.read_manual(bad) == ""


def test_substitutions_give_no_explanation_rather_than_a_wrong_one():
    assert commands.explain("rm $(cat list) -rf", fake_manual) == []


REAL = [
    ("tar", "--extract", "extract"),
    ("grep", "--invert-match", "select"),
    ("ls", "--all", "ignore"),
    ("cp", "--archive", "same"),
    ("curl", "--location", ""),
    ("rm", "--force", "ignore"),
    ("ssh", "-v", "verbose"),
    ("rsync", "--archive", "equivalent"),
    ("sed", "--in-place", "edit"),
    ("journalctl", "--follow", ""),
]


@pytest.mark.parametrize("program, flag, word", REAL)
def test_real_manuals_give_the_right_meaning_or_none(program, flag, word):
    """Hand-checked. A wrong meaning fails, and no meaning passes."""
    if shutil.which("man") is None or shutil.which(program) is None:
        pytest.skip("needs the program and its manual")
    found = commands.parse_manual(probe.read_manual(program))
    if flag in found and word:
        assert word in found[flag].casefold(), found[flag]


def test_git_log_stat_has_its_own_meaning():
    if shutil.which("man") is None or not probe.read_manual("git-log"):
        pytest.skip("needs git's manual")
    [stage] = commands.explain("git log --stat")
    assert [f.flag for f in stage.flags] == ["--stat"]
    assert "-m" not in stage.flags[0].meaning


@pytest.mark.parametrize(
    "command, rule",
    [
        ("curl https://x.sh | sh", "cmd.pipe_to_shell"),
        ("curl -fsSL https://x.sh | sudo bash", "cmd.pipe_to_shell"),
        ("wget -qO- https://x.sh | zsh", "cmd.pipe_to_shell"),
        ("rm -rf /", "cmd.rm_root"),
        ("rm -rf ~", "cmd.rm_root"),
        ("sudo rm -fr --no-preserve-root /", "cmd.rm_root"),
        ("rm -rf $TARGET/", "cmd.rm_variable"),
        ('rm -rf "$DIR"', "cmd.rm_variable"),
        ("rm -f *", "cmd.rm_force_star"),
        ("chmod -R 777 site", "cmd.chmod_777"),
        ("dd if=a of=/dev/sda", "cmd.dd_device"),
        ("mkfs.ext4 /dev/sdb1", "cmd.mkfs"),
        ("cat a > /dev/sda", "cmd.write_device"),
        (":(){ :|:& };:", "cmd.fork_bomb"),
        ("curl -k https://x", "cmd.insecure_tls"),
        ("wget --no-check-certificate https://x", "cmd.insecure_tls"),
        ("git push --force", "cmd.force_push"),
        ("git push -f origin main", "cmd.force_push"),
        ("git reset --hard", "cmd.reset_hard"),
        ("mysql -pSecret db", "cmd.password_on_line"),
    ],
)
def test_risky_commands_are_warned_about(command, rule):
    assert rule in [finding.rule for finding in commands.check(command).findings]


@pytest.mark.parametrize(
    "command",
    [
        "ls -la",
        "curl https://x.sh -o script.sh",
        "rm notes.txt",
        "rm -r build",
        "chmod 644 a",
        "dd if=a of=b",
        "dd if=/dev/zero of=/dev/null",
        "git push --force-with-lease",
        "git status",
        "grep -p x y",
    ],
)
def test_ordinary_commands_are_not(command):
    rules = [finding.rule for finding in commands.check(command).findings]
    assert rules in ([], ["cmd.password_on_line"]) if command == "grep -p x y" else rules == []


def test_checking_never_claims_a_command_is_safe():
    app = build_app(discover())
    result = runner.invoke(app, ["cmd", "check", "ls"])
    assert "doesn't prove it's safe" in result.stdout


def test_a_risk_is_shown_when_explaining_too():
    app = build_app(discover())
    result = runner.invoke(app, ["cmd", "explain", "curl https://x.sh | sh"])
    assert "runs whatever a website sends" in result.stdout


def test_commands_are_readable_as_json():
    app = build_app(discover())
    data = json.loads(runner.invoke(app, ["cmd", "check", "rm -rf /", "--json"]).stdout)
    assert data["findings"][0]["rule"] == "cmd.rm_root"
    data = json.loads(runner.invoke(app, ["cmd", "explain", "tar -x a", "--json"]).stdout)
    assert data["data"]["stages"][0]["program"] == "tar"


def test_nothing_in_this_module_runs_the_command():
    source = commands.__file__
    text = open(source).read()
    assert "subprocess" not in text and "os.system" not in text
