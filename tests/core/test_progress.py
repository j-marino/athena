import stat

import pytest

from athena.core.findings import Finding
from athena.domains.ctf.progress import (
    Progress,
    ProgressError,
    default_progress_file,
    load,
    parse,
    render,
    save,
)

FLAG = Finding("a.txt", "flag", "misc", "flag{x_y}", "Found as base64.")
CLUE = Finding("b", "clue", "pwn", "Risky: gets", "Line 1\nLine 2", ("gdb ./b", "checksec ./b"))


def sample():
    return Progress(
        "ctf", "/ctf/chal", "MYCTF", [FLAG, CLUE], {FLAG.key}, "- tried gdb\n- ask team"
    )


def test_round_trip_keeps_everything(tmp_path):
    file = tmp_path / "nested" / "p.md"
    save(sample(), file)
    loaded = load(file, "ctf")
    assert loaded.path == "/ctf/chal"
    assert loaded.flag_prefix == "MYCTF"
    assert {finding.title for finding in loaded.findings} == {"flag{x_y}", "Risky: gets"}
    assert loaded.done == {FLAG.key}
    assert loaded.notes == "- tried gdb\n- ask team"
    clue = next(finding for finding in loaded.findings if finding.kind == "clue")
    assert clue.commands == ("gdb ./b", "checksec ./b")
    assert clue.detail == "Line 1\nLine 2"


def test_file_is_a_readable_report():
    text = render(sample())
    assert "# CTF progress: chal" in text
    assert "## Possible flags" in text
    assert "- [x] flag{x_y} (a.txt)" in text
    assert "- [ ] Risky: gets (b)" in text
    assert "  - `gdb ./b`" in text
    assert "false positives" in text
    assert "## Notes" in text


def test_file_is_private_and_leaves_no_temporary_files(tmp_path):
    file = tmp_path / "p.md"
    save(sample(), file)
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert [path.name for path in tmp_path.iterdir()] == ["p.md"]


def test_hand_edited_notes_are_loaded(tmp_path):
    file = tmp_path / "p.md"
    save(sample(), file)
    file.write_text(file.read_text() + "\nmy extra line\n")
    assert "my extra line" in load(file, "ctf").notes


def test_notes_heading_inside_findings_cannot_confuse_loading(tmp_path):
    tricky = Finding("a", "clue", "misc", "## Notes", "## Notes\nfake")
    file = tmp_path / "p.md"
    save(Progress("ctf", findings=[tricky], notes="real notes"), file)
    assert load(file, "ctf").notes == "real notes"


def test_awkward_text_round_trips(tmp_path):
    finding = Finding('a: "b" #c', "clue", "misc", "---\ntitle: x", "ünïcödé: {x}")
    file = tmp_path / "p.md"
    save(Progress("ctf", findings=[finding]), file)
    loaded = load(file, "ctf").findings[0]
    assert loaded.path == 'a: "b" #c'
    assert loaded.detail == "ünïcödé: {x}"


@pytest.mark.parametrize(
    "text",
    [
        "just some notes",
        "",
        "---\nname: Jane\n---\n",
        "---\n[unclosed\n---\n",
        "---\n- a list\n---\n",
        "---\nathena_progress: 99\ntool: ctf\n---\n",
    ],
)
def test_other_files_are_refused(text):
    with pytest.raises(ProgressError):
        parse(text, "ctf")


def test_file_for_another_tool_is_refused():
    with pytest.raises(ProgressError, match="steg"):
        parse(render(Progress("steg")), "ctf")


def test_yaml_cannot_run_code():
    text = (
        '---\nathena_progress: 1\ntool: ctf\npath: !!python/object/apply:os.system ["true"]\n---\n'
    )
    with pytest.raises(ProgressError):
        parse(text, "ctf")


def test_loaded_text_is_sanitized_and_bad_entries_are_dropped():
    text = (
        '---\nathena_progress: 1\ntool: ctf\npath: "a\\e[2Jb"\nfindings:\n'
        '  - {kind: clue, title: "x\\e[2Jy", commands: ["ls\\e[2J", 5]}\n'
        "  - {kind: evil, title: z}\n  - not a dict\n---\n"
    )
    loaded = parse(text, "ctf")
    assert loaded.path == "a[2Jb"
    assert len(loaded.findings) == 1
    assert loaded.findings[0].title == "x[2Jy"
    assert loaded.findings[0].commands == ("ls[2J",)


def test_missing_file_is_explained(tmp_path):
    with pytest.raises(ProgressError, match="Couldn't read"):
        load(tmp_path / "absent.md", "ctf")


def test_oversized_file_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr("athena.domains.ctf.progress.MAX_FILE_BYTES", 5)
    file = tmp_path / "p.md"
    file.write_text("x" * 50)
    with pytest.raises(ProgressError, match="too large"):
        load(file, "ctf")


def test_save_failure_is_explained(tmp_path):
    (tmp_path / "blocker").write_text("x")
    with pytest.raises(ProgressError, match="Couldn't save"):
        save(sample(), tmp_path / "blocker" / "p.md")


@pytest.mark.parametrize(
    ("path", "name"),
    [("/ctf/my chal/", "my-chal.md"), ("", "challenge.md"), ("../..", "challenge.md")],
)
def test_default_file_name_is_always_safe(path, name, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert default_progress_file("ctf", path) == tmp_path / "athena" / "ctf" / name
