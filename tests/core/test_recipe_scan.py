from pathlib import Path

import pytest

from athena.core import history, recipe_scan, recipes, sandbox

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")


@pytest.fixture
def section(tmp_path, monkeypatch):
    folder = tmp_path / "builtin"
    monkeypatch.setattr(recipes, "BUILTIN_DIR", folder)

    def add(name, text, section="ctf"):
        (folder / section).mkdir(parents=True, exist_ok=True)
        (folder / section / f"{name}.sh").write_text(text)

    return add


@pytest.fixture
def challenge(tmp_path):
    folder = tmp_path / "challenge"
    folder.mkdir()
    (folder / "a.txt").write_text("nothing here\nthe secret is out\nflag{from_a_recipe}\n")
    (folder / "b.bin").write_bytes(b"\x00\x01binary")
    return folder


@needs_sandbox
def test_recipes_run_and_their_output_becomes_findings(section, challenge):
    section("cat", "# athena: when = text\n# athena: clue = secret => A secret line\ncat {file}")
    findings = list(recipe_scan.scan("ctf", str(challenge)))
    by_kind = {finding.kind: finding for finding in findings}
    assert by_kind["flag"].title == "flag{from_a_recipe}"
    assert by_kind["clue"].title == "A secret line"
    assert by_kind["output"].path == "a.txt"
    assert "the secret is out" in by_kind["output"].detail
    assert {finding.path for finding in findings} == {"a.txt"}  # 'when' skipped b.bin.


@needs_sandbox
def test_every_run_is_in_the_history(section, challenge):
    section("cat", "# athena: title = Show it\n# athena: when = text\ncat {file}")
    list(recipe_scan.scan("ctf", str(challenge)))
    [entry] = history.load("ctf")
    assert entry.title == "Show it" and entry.recipe == "cat"
    assert entry.file == str(challenge / "a.txt")
    assert "flag{from_a_recipe}" in entry.output and entry.status == "ok"


@needs_sandbox
def test_quiet_recipes_only_add_flags_and_clues(section, challenge):
    section("cat", "# athena: show = clues\n# athena: when = text\ncat {file}")
    kinds = {finding.kind for finding in recipe_scan.scan("ctf", str(challenge))}
    assert kinds == {"flag"}


@needs_sandbox
def test_slow_recipes_time_out(section, challenge):
    section("slow", "# athena: when = text\n# athena: timeout = 1\nsleep 30")
    [finding] = list(recipe_scan.scan("ctf", str(challenge / "a.txt")))
    assert finding.kind == "warning" and "timed out" in finding.title


def test_without_a_sandbox_recipes_are_only_shown(section, challenge, monkeypatch):
    monkeypatch.setattr(sandbox, "problem", lambda: "bubblewrap isn't installed.")
    section("cat", "# athena: title = Show it\n# athena: when = text\ncat {file}")
    [finding] = list(recipe_scan.scan("ctf", str(challenge)))
    assert finding.kind == "tip" and "bubblewrap" in finding.detail
    assert finding.commands == (f"cat {challenge / 'a.txt'}",)
    assert history.load("ctf") == []


def test_recipes_needing_missing_programs_are_skipped(section, challenge):
    section("x", "# athena: needs = no-such-program-athena\nls {file}")
    assert list(recipe_scan.scan("ctf", str(challenge))) == []


def test_broken_recipes_are_reported(section, challenge):
    section("bad", "{file}")
    [finding] = list(recipe_scan.scan("ctf", str(challenge)))
    assert finding.kind == "warning" and "never does" in finding.detail


def test_a_missing_path_is_an_error(section, tmp_path):
    section("cat", "cat {file}")
    with pytest.raises(recipe_scan.RecipeScanError):
        list(recipe_scan.scan("ctf", str(tmp_path / "missing")))


@needs_sandbox
def test_the_sandbox_has_no_network_home_or_write_access(tmp_path):
    file = tmp_path / "f"
    file.write_text("x")
    inside = sandbox.inside_path(file)
    script = (
        f"ls {Path.home()} >/dev/null 2>&1 && echo HOME-VISIBLE; "
        f"{{ echo y > {inside}; }} 2>/dev/null && echo FILE-WRITABLE; "
        "(exec 3<>/dev/tcp/1.1.1.1/80) 2>/dev/null && echo NETWORK; "
        "touch /usr/athena-test 2>/dev/null && echo SYSTEM-WRITABLE; "
        "touch /work/scratch && echo scratch-ok"
    )
    result = sandbox.run(script, file, timeout=10)
    assert result.output.strip() == "scratch-ok"
    assert file.read_text() == "x"
