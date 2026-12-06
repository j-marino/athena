import os

from athena.core.paths import MAX_MATCHES, complete_path, match_label


def test_one_match_completes_fully_and_folders_get_a_slash(tmp_path):
    (tmp_path / "challenge").mkdir()
    result = complete_path(str(tmp_path / "cha"))
    assert result.matches == (str(tmp_path / "challenge") + "/",)


def test_file_gets_no_slash(tmp_path):
    (tmp_path / "notes.txt").write_text("x")
    assert complete_path(str(tmp_path / "no")).matches == (str(tmp_path / "notes.txt"),)


def test_several_matches_give_their_shared_start(tmp_path):
    (tmp_path / "flag1.txt").write_text("x")
    (tmp_path / "flag2.txt").write_text("x")
    result = complete_path(str(tmp_path / "f"))
    assert len(result.matches) == 2
    assert result.common == str(tmp_path / "flag")


def test_trailing_slash_lists_the_folder(tmp_path):
    (tmp_path / "a").write_text("x")
    (tmp_path / "b").write_text("x")
    assert len(complete_path(f"{tmp_path}/").matches) == 2


def test_hidden_files_only_appear_when_asked_for(tmp_path):
    (tmp_path / ".secret").write_text("x")
    assert complete_path(f"{tmp_path}/").matches == ()
    assert complete_path(f"{tmp_path}/.").matches == (f"{tmp_path}/.secret",)


def test_tilde_stays_as_typed(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "ctf").mkdir()
    assert complete_path("~").matches == ("~/",)
    assert complete_path("~/c").matches == ("~/ctf/",)


def test_relative_paths_and_spaces(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "my folder").mkdir()
    assert complete_path("my").matches == ("my folder/",)


def test_no_matches_or_missing_folder(tmp_path):
    assert complete_path(str(tmp_path / "nope")).matches == ()
    assert complete_path("/does/not/exist/x").matches == ()


def test_control_characters_in_names_are_left_out(tmp_path):
    (tmp_path / "bad\x1b[2Jname").write_text("x")
    (tmp_path / "good").write_text("x")
    assert complete_path(f"{tmp_path}/").matches == (f"{tmp_path}/good",)


def test_long_listings_are_limited(tmp_path):
    for index in range(MAX_MATCHES + 5):
        (tmp_path / f"f{index}").write_text("x")
    result = complete_path(f"{tmp_path}/f")
    assert len(result.matches) == MAX_MATCHES
    assert result.truncated


def test_unreadable_folder_gives_nothing(tmp_path):
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        if not os.access(locked, os.R_OK):
            assert complete_path(f"{locked}/").matches == ()
    finally:
        locked.chmod(0o700)


def test_matches_are_listed_by_short_name():
    assert match_label("/a/b/flag.txt") == "flag.txt"
    assert match_label("/a/b/folder/") == "folder/"
    assert match_label("~/") == "~/"
