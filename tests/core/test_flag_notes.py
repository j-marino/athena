import json

import pytest

from athena.core import cli_assist, flag_notes, settings
from athena.core.terminal import Command

# Flags in Athena's suggestions that have no note yet. Adding to this list is a choice.
UNEXPLAINED = {"head -50", "head -60", "head -n"}


def flags_of(command):
    return [note.flag for note in flag_notes.notes_for(command)]


def test_a_flag_means_something_different_per_program():
    binwalk = flag_notes.notes_for("binwalk -e a.png")[0].meaning
    assert "extract" in binwalk
    assert flag_notes.notes_for("ssh -e none host") == []


def test_unknown_flags_and_programs_say_nothing():
    assert flag_notes.notes_for("binwalk --made-up a.png") == []
    assert flag_notes.notes_for("madeuptool -e a.png") == []
    assert flag_notes.short_line("madeuptool -e a.png") == ""


def test_letters_only_split_for_programs_that_work_that_way():
    assert flags_of("tar -tvf a.tar") == ["-t", "-v", "-f"]
    assert flags_of("grep -iE x y") == ["-i", "-E"]
    assert flags_of("find . -type f") == ["-type"]
    assert flags_of("binwalk -eC x y") == []
    assert flags_of("tar -tq a.tar") == []


def test_every_stage_of_a_pipeline_and_values_after_equals():
    assert flags_of("strings -a -n 6 a | grep -iE 'x|y'") == ["-a", "-n", "-i", "-E"]
    assert flags_of("john --wordlist=/tmp/x h") == ["--wordlist"]
    assert flags_of("sudo tar -xf a") == ["-x", "-f"]


def test_a_subcommand_has_its_own_flags():
    assert flags_of("git -C . log --all --oneline") == ["-C", "--all", "--oneline"]
    assert "-sf" in flags_of("steghide extract -sf a.jpg -p x")
    assert flags_of("git status -s") == []


@pytest.mark.parametrize(
    "command", ["x $(rm -rf ~) -e", "binwalk `id` -e", "cat <<EOF", "bad 'quote -e", "a\nb -e"]
)
def test_commands_that_cannot_be_read_safely_give_nothing(command):
    assert flag_notes.notes_for(command) == []


def test_a_line_is_short_and_each_flag_is_explained_once():
    seen = set()
    first = flag_notes.short_line("tar -tvzf a", seen)
    assert first.count("   ") == flag_notes.MAX_PER_LINE - 1 and "-t " in first
    second = flag_notes.short_line("tar -tvzf a", seen)
    assert "-t " not in second and "-f " in second
    assert flag_notes.short_line("tar -tvzf a", seen) == ""
    assert "\n" not in first


def test_it_can_be_turned_off():
    assert flag_notes.enabled()
    settings.set_value(flag_notes.SETTING, False)
    assert not flag_notes.enabled()


def test_every_note_is_short_plain_text():
    for entry in json.loads(flag_notes.DATA_FILE.read_text()).values():
        for flag, meaning in entry["flags"].items():
            assert flag.startswith("-") and 0 < len(meaning) <= 60


def test_flags_in_athenas_own_suggestions_are_explained(tmp_path):
    """A new suggestion can't quietly skip this: each flag has a note or is listed above."""
    file = tmp_path / "a.zip"
    file.write_bytes(b"PK\x03\x04" + b"0" * 64)
    samples = [
        ("strings a.zip", 0),
        ("binwalk a.zip", 0),
        ("binwalk -e a.zip", 0),
        ("unzip a.zip", 1),
        ("john h", 0),
        ("hashcat h", 0),
        ("curl http://x.test/", 0),
        ("nmap x.test", 0),
        ("./a.zip", 0),
        ("git clone x", 0),
        ("steghide extract -sf a.zip", 1),
    ]
    missing = set()
    for text, code in samples:
        for item in cli_assist.suggest(Command("1", code, str(tmp_path), text)):
            if "\n" in item.payload:
                continue
            known = set(flags_of(item.payload))
            for stage in flag_notes._stages(item.payload):
                for word in stage[1:]:
                    name = word.split("=")[0]
                    if name.startswith("-") and len(name) > 1 and name not in known:
                        clustered = all(f"-{c}" in known for c in name[1:])
                        if not clustered and f"{stage[0]} {name}" not in UNEXPLAINED:
                            missing.add(f"{stage[0]} {name}")
    assert missing == set()


def test_no_program_is_listed_twice_in_the_notes():
    """JSON lets a later entry silently replace an earlier one, which loses flags."""
    pairs = json.loads(flag_notes.DATA_FILE.read_text(), object_pairs_hook=list)
    names = [name for name, _entry in pairs]
    assert len(names) == len(set(names))
