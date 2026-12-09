"""Your code stays yours, a check can't change it, and the compiler stays read-only."""

from pathlib import Path

import pytest

from athena.tools.systems import checking, levels, toolchain, workspace

needs_rust = pytest.mark.skipif(not checking.can_build(), reason="needs bubblewrap and Rust")


def setup_level(tmp_path):
    level = levels.get("rust/first-fix")
    subject = levels.subject_of(level)
    return level, subject, workspace.temporary_place(tmp_path)


def test_starting_writes_the_files_once_and_never_over_yours(tmp_path):
    level, subject, place = setup_level(tmp_path)
    folder = workspace.start(level, subject, place)
    assert (folder / "Cargo.toml").is_file()
    (folder / "src" / "lib.rs").write_text("mine")
    workspace.start(level, subject, place)
    assert (folder / "src" / "lib.rs").read_text() == "mine"


def test_the_default_places_are_under_the_scratch_folders_of_the_tests():
    place = workspace.default_place()
    assert ".cargo" not in str(place.work_root) and ".rustup" not in str(place.work_root)


def test_the_sandbox_words_hold_only_a_read_only_toolchain(monkeypatch):
    subject = levels.subject_info("rust")
    words = toolchain.sandbox_words(subject)
    assert "--bind" not in words, "nothing from the toolchain may be writable"
    assert words[words.index("CARGO_HOME") + 1].startswith("/lab")
    assert words[words.index("CARGO_TARGET_DIR") + 1].startswith("/lab")


def test_no_level_can_use_the_network_or_run_things_at_build_time():
    for level in levels.all_levels():
        names = {item.path for item in (*level.start, *level.hidden)}
        assert "build.rs" not in names, level.id
        assert not any(name.startswith(".cargo") for name in names), level.id


@needs_rust
def test_a_check_leaves_your_folder_exactly_as_it_was(tmp_path):
    level, subject, place = setup_level(tmp_path)
    folder = workspace.start(level, subject, place)
    before = sorted(path.name for path in folder.rglob("*"))
    result = checking.check(level, subject, place)
    assert not result.solved and "E0425" in result.error_codes
    assert sorted(path.name for path in folder.rglob("*")) == before
    assert not (folder / "target").exists() and not (folder / "tests").exists()


@needs_rust
def test_code_in_a_check_cannot_write_to_your_folder_or_see_home(tmp_path):
    level, subject, place = setup_level(tmp_path)
    folder = workspace.start(level, subject, place)
    (folder / "src" / "lib.rs").write_text(
        """
pub fn uptime_text(_: u64) -> String {
    let wrote = std::fs::write("/work/planted", "x").is_ok();
    let home = std::path::Path::new("/home").exists();
    let net = std::net::TcpStream::connect("1.1.1.1:53").is_ok();
    format!("{wrote} {home} {net}")
}
"""
    )
    result = checking.check(level, subject, place)
    assert "false false false" in result.text()
    assert not Path(folder, "planted").exists()


@needs_rust
def test_a_program_that_never_ends_is_stopped(tmp_path, monkeypatch):
    level, subject, place = setup_level(tmp_path)
    folder = workspace.start(level, subject, place)
    (folder / "src" / "lib.rs").write_text(
        "pub fn uptime_text(_: u64) -> String { loop { std::hint::spin_loop(); } }"
    )
    step = subject.steps["test"]
    short = type(step)(step.run, step.diagnostics, step.results, step.programs, 3)
    monkeypatch.setitem(subject.steps, "test", short)
    result = checking.check(level, subject, place)
    assert not result.solved and "didn't finish" in result.text()


@needs_rust
def test_a_crate_from_the_network_gets_a_plain_explanation(tmp_path):
    level, subject, place = setup_level(tmp_path)
    folder = workspace.start(level, subject, place)
    manifest = folder / "Cargo.toml"
    manifest.write_text(manifest.read_text() + '\n[dependencies]\nserde = "1"\n')
    result = checking.check(level, subject, place)
    assert not result.solved and checking.NO_NETWORK in result.text()


@needs_rust
def test_reset_brings_back_the_start(tmp_path):
    level, subject, place = setup_level(tmp_path)
    folder = workspace.start(level, subject, place)
    (folder / "src" / "lib.rs").write_text("mine")
    workspace.reset(level, place)
    assert not workspace.exists(level, place)
    workspace.start(level, subject, place)
    assert "minuts" in (folder / "src" / "lib.rs").read_text()
