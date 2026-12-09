"""The faster paths: finding XOR keys directly, and handing large files to the flags recipe."""

import os
import threading

import pytest

from athena.core import recipe_scan, recipes, sandbox
from athena.core.findings import Finding
from athena.domains.ctf.flags import DELEGATE_MIN_BYTES, find_flags, is_known_flag
from athena.tools.ctf.scan import analyze_path as ctf_scan
from athena.tools.steg.scan import analyze_path as steg_scan

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")


@pytest.mark.parametrize(
    ("flag", "key", "prefix"),
    [(b"flag{xor}", 0x37, ""), (b"MYCTF{mine}", 0x99, "MYCTF"), (b"picoCTF{x_y}", 0x5A, "")],
)
def test_single_byte_xor_keys_are_found_directly(flag, key, prefix):
    data = os.urandom(5000) + bytes(byte ^ key for byte in flag) + os.urandom(5000)
    hits = {hit.value: hit.how for hit in find_flags(data, prefix)}
    assert hits[flag.decode()] == f"XOR with key 0x{key:02x}"


def test_known_flags_are_told_apart_from_flag_shaped_strings():
    assert is_known_flag("flag{xy}") and is_known_flag("MYCTF{xy}", "MYCTF")
    assert not is_known_flag("ILOVEYOU{MAHA}")


def big_file(folder, name="big.bin"):
    file = folder / name
    file.write_bytes(os.urandom(DELEGATE_MIN_BYTES) + b"flag{in_a_big_file}")
    return file


@pytest.mark.parametrize("scan", [ctf_scan, steg_scan])
def test_large_files_are_left_to_the_flags_recipe_only_when_it_runs(tmp_path, scan):
    file = big_file(tmp_path, "big.png")
    file.write_bytes(b"\x89PNG\r\n\x1a\n" + file.read_bytes())

    def titles(**options):
        try:
            return {finding.title for finding in scan(str(file), **options)}
        except Exception:  # steg can reject a broken PNG after the flag search
            return set()

    assert "flag{in_a_big_file}" in titles()
    assert "flag{in_a_big_file}" not in titles(delegate=frozenset({"flags"}))


def test_folders_are_not_scanned_recursively_unless_asked(tmp_path):
    (tmp_path / "top.txt").write_text("flag{top}")
    (tmp_path / "inner").mkdir()
    (tmp_path / "inner" / "deep.txt").write_text("flag{deep}")
    shallow = {finding.title for finding in ctf_scan(str(tmp_path))}
    assert "flag{top}" in shallow and "flag{deep}" not in shallow
    assert "1 subfolder wasn't scanned" in shallow
    deep = {finding.title for finding in ctf_scan(str(tmp_path), recursive=True)}
    assert {"flag{top}", "flag{deep}"} <= deep


@pytest.fixture
def recipe(monkeypatch, tmp_path):
    folder = tmp_path / "builtin"
    monkeypatch.setattr(recipes, "BUILTIN_DIR", folder)

    def add(name, text):
        (folder / "ctf").mkdir(parents=True, exist_ok=True)
        (folder / "ctf" / f"{name}.sh").write_text(text)

    return add


@needs_sandbox
def test_recipes_follow_the_recursive_option(recipe, tmp_path):
    recipe("cat", "cat {file}")
    root = tmp_path / "challenge"
    (root / "inner").mkdir(parents=True)
    (root / "top.txt").write_text("flag{top}")
    (root / "inner" / "deep.txt").write_text("flag{deep}")
    stop = threading.Event()
    shallow = {f.title for f in recipe_scan.scan("ctf", str(root), stop=stop)}
    assert "flag{top}" in shallow and "flag{deep}" not in shallow
    assert "1 subfolder wasn't scanned" in shallow
    deep = {f.title for f in recipe_scan.scan("ctf", str(root), stop=stop, recursive=True)}
    assert {"flag{top}", "flag{deep}"} <= deep


@needs_sandbox
def test_the_flags_recipe_is_delegated_only_when_usable(recipe, monkeypatch):
    recipe("flags", "# athena: replaces = flags\nstrings {file}")
    assert recipe_scan.delegated("ctf") == {"flags"}
    assert recipe_scan.delegated("ctf", with_recipes=False) == frozenset()
    monkeypatch.setattr(sandbox, "available", lambda: False)
    assert recipe_scan.delegated("ctf") == frozenset()


@needs_sandbox
def test_athenas_flags_recipe_finds_flags_in_large_files(tmp_path):
    from athena.core import recipes as real

    builtin = real.Path(real.__file__).resolve().parent.parent / "parts" / "ctf" / "recipes"
    file = big_file(tmp_path)
    section = real.load_section("ctf", builtin_dir=builtin)
    flags_recipe = section.get("flags")
    found = list(recipe_scan.run_one("ctf", flags_recipe, file))
    assert "flag{in_a_big_file}" in {finding.title for finding in found}


@needs_sandbox
def test_many_flag_shaped_strings_are_summarised(recipe, tmp_path):
    recipe("cat", "cat {file}")
    words = "\n".join(f"WORD{n}{{x{n}}}" for n in range(20)) + "\nflag{real_one}\n"
    (tmp_path / "list.txt").write_text(words)
    findings = list(recipe_scan.scan("ctf", str(tmp_path / "list.txt")))
    flags = [f.title for f in findings if f.kind == "flag"]
    assert flags == ["flag{real_one}"]
    assert any(f.title == "20 flag-like strings" for f in findings)


def test_learning_resources_match_the_finding():
    from athena.core.learning import _library, resources_for, topics_for

    canary = Finding("chal", "clue", "pwn", "No stack canary, so a buffer overflow may work")
    assert topics_for(canary)[:2] == ["no-canary", "buffer-overflow"]
    assert "canaries" in resources_for(canary)[0].url
    assert resources_for(Finding("a", "flag", "misc", "flag{x}")) == []
    library = _library()
    assert library["general"] and all(
        item.url.startswith("https://") for items in library.values() for item in items
    )
