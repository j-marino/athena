import functools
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


# Each flag, and a word its real meaning must contain. Checked by hand against the manuals on
# Fedora 45 (coreutils 9, GNU grep, tar and sed, curl 8, wget2, OpenSSH, util-linux, git 2).
# When the parser gives a meaning, it must have the word, or the test fails: it's wrong. When it
# gives none, it passes, since saying nothing is always allowed.
REAL = {
    "tar": {
        "-x": "extract",
        "--extract": "extract",
        "-t": "list",
        "--list": "list",
        "-c": "create",
        "--create": "create",
        "-v": "verbos",
        "--verbose": "verbos",
        "-z": "gzip",
        "--gzip": "gzip",
        "-f": "archive",
        "--file": "archive",
        "-C": "change to",
        "-j": "bzip2",
    },
    "grep": {
        "-i": "case",
        "--ignore-case": "case",
        "-v": "invert",
        "--invert-match": "select",
        "-r": "recursive",
        "-n": "line number",
        "-l": "name",
        "-c": "count",
        "-E": "extended",
        "-w": "whole words",
        "-o": "only",
        "-A": "after",
    },
    "ls": {
        "-a": "starting with .",
        "--all": "starting with .",
        "-l": "long",
        "-h": "sizes",
        "-R": "recursive",
        "-t": "time",
        "-S": "size",
        "-r": "reverse",
        "-d": "directories themselves",
    },
    "cp": {
        "-r": "recursive",
        "-a": "preserve",
        "--archive": "preserve",
        "-i": "prompt",
        "-v": "explain",
        "-p": "preserve",
        "-u": "update",
    },
    "mv": {"-i": "prompt", "-f": "do not prompt", "-n": "do not overwrite", "-v": "explain"},
    "rm": {
        "-r": "recursive",
        "-f": "ignore",
        "--force": "ignore",
        "-i": "prompt",
        "-v": "explain",
        "-d": "empty",
    },
    "mkdir": {"-p": "parent", "-v": "message", "-m": "mode"},
    "chmod": {"-R": "recursive", "-v": "diagnostic"},
    "chown": {"-R": "recursive", "-h": "symbolic"},
    "curl": {
        "-o": "file",
        "-O": "remote file",
        "-L": "moved",
        "--location": "moved",
        "-s": "silent",
        "-I": "headers",
        "-i": "headers",
        "-k": "secure",
        "-X": "method",
        "-H": "header",
        "-d": "data",
        "-f": "fail",
        "-u": "username",
    },
    "wget": {"-O": "document", "-q": "output", "-c": "continue", "-r": "recursive"},
    "ssh": {
        "-p": "port",
        "-i": "identity",
        "-v": "verbose",
        "-L": "local",
        "-N": "remote command",
        "-X": "x11",
        "-J": "jump",
        "-T": "pseudo-terminal",
    },
    "scp": {"-r": "recursive", "-P": "port", "-i": "identity"},
    "rsync": {
        "-a": "archive",
        "--archive": "equivalent",
        "-v": "verbos",
        "-z": "compress",
        "-n": "trial run",
        "--delete": "delete",
        "-P": "partial",
    },
    "sed": {"-i": "in place", "--in-place": "edit", "-n": "suppress", "-E": "extended"},
    "journalctl": {
        "-b": "boot",
        "-u": "unit",
        "-f": "new entries",
        "--follow": "new entries",
        "-e": "end",
        "-x": "explanation",
        "-k": "kernel",
        "-p": "priority",
    },
    "systemctl": {"--user": "user", "--now": "started", "--failed": "failed", "-a": "all"},
    "du": {"-h": "human", "-s": "total", "-a": "all files"},
    "df": {"-h": "sizes", "-T": "type"},
    "head": {"-n": "lines", "-c": "bytes"},
    "tail": {"-n": "lines", "-f": "grows"},
    "sort": {"-n": "numerical", "-r": "reverse", "-u": "first", "-h": "human", "-k": "key"},
    "uniq": {"-c": "occurrences", "-d": "duplicate", "-u": "unique"},
    "wc": {"-l": "newline", "-w": "word", "-c": "byte"},
    "diff": {"-u": "unified", "-r": "recursive", "-q": "differ"},
    "file": {"-b": "brief", "-i": "mime", "-L": "symlink"},
    "xxd": {"-r": "reverse", "-p": "hex", "-l": "octets"},
    "strings": {"-n": "characters", "-a": "whole"},
    "base64": {"-d": "decode", "-w": "wrap"},
    "unzip": {"-l": "list", "-d": "directory", "-o": "overwrite"},
    "gzip": {"-d": "decompress", "-k": "keep"},
    "ln": {"-s": "symbolic", "-f": "remove"},
    "cat": {"-n": "number", "-A": "-vet"},
    "touch": {"-t": "time", "-a": "access"},
    "date": {"-u": "utc", "-d": "string"},
    "uname": {"-a": "all", "-r": "release"},
    "free": {"-h": "human"},
    "lsblk": {"-f": "filesystems"},
    "ps": {"-e": "all processes", "-f": "full"},
    "git-log": {
        "--oneline": "oneline",
        "--stat": "diffstat",
        "--graph": "graph",
        "--all": "refs",
        "-p": "patch",
    },
    "git-commit": {"-m": "message", "-a": "stage", "--amend": "tip"},
    "git-push": {"-u": "upstream", "--force-with-lease": "force"},
    "git-clone": {"--depth": "shallow"},
    "nmap": {"-sV": "version", "-p": "port"},
    "less": {"-N": "line number"},
    "find": {"-name": "name", "-type": "type"},
}
REAL_PAIRS = [(p, flag, word) for p, flags in REAL.items() for flag, word in flags.items()]


@functools.cache
def _parsed(page: str) -> dict[str, str]:
    return commands.parse_manual(probe.read_manual(page))


def test_the_hand_checked_table_is_big_enough():
    assert len(REAL_PAIRS) >= 60


@pytest.mark.parametrize("program, flag, word", REAL_PAIRS)
def test_real_manuals_give_the_right_meaning_or_none(program, flag, word):
    """Hand-checked. A wrong meaning fails, and no meaning passes."""
    binary = program.split("-", 1)[0]
    if shutil.which("man") is None or shutil.which(binary) is None:
        pytest.skip("needs the program and its manual")
    found = _parsed(program)
    if flag in found:
        assert word.casefold() in found[flag].casefold(), found[flag]


def test_a_meaning_that_does_not_tell_two_flags_apart_is_not_used():
    """Found on grep's manual, where -c and -l both began 'Suppress normal output'."""
    text = """\
       -c, --count
              Suppress normal output; instead print a count of matching lines.

       -l, --files-with-matches
              Suppress normal output; instead print the name of each file.

       -a, --all
              do not ignore entries starting with .

       -I     (HTTP FTP FILE) Fetch the headers only!
"""
    found = commands.parse_manual(text)
    assert "-c" not in found and "-l" not in found and "--count" not in found
    assert "-a" not in found, "It stops mid-sentence once the full stop goes."
    assert found["-I"] == "fetch the headers only!"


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


def test_manuals_are_cached_until_the_program_changes(tmp_path, monkeypatch):
    program = tmp_path / "bin" / "frob"
    program.parent.mkdir()
    program.write_text("")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(program.parent))
    reads = []

    def read(name):
        reads.append(name)
        return "NAME\n       frob - frobs\n\nOPTIONS\n       -z     Zap the frobs.\n"

    monkeypatch.setattr(commands.probe, "read_manual", read)
    for _ in range(2):
        [stage] = commands.explain("frob -z")
        assert stage.flags[0].meaning == "zap the frobs" and stage.summary == "frobs"
    assert reads == ["frob"], "The second time came from the cache."
    program.write_text("a newer version")
    commands.explain("frob -z")
    assert reads == ["frob", "frob"]
    cache = next(commands._cache_dir().glob("frob-*.json"))
    cache.write_text("{not json")
    assert commands.explain("frob -z")[0].flags[0].meaning == "zap the frobs"
