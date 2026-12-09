"""Every shipped level is played for real: doing nothing fails, and each solution solves it."""

import re

import pytest

from athena.core import sandbox
from athena.core.sanitize import sanitize
from athena.tools.games import lab, levels, netlab, verify

LEVELS = levels.all_levels()
needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
IDS = [level.id for level in LEVELS]


def test_each_subject_has_a_title_and_install_commands_for_each_system():
    assert len(set(IDS)) == len(IDS)
    subjects = levels.subjects()
    assert {level.subject for level in LEVELS} == {item.name for item in subjects}
    for subject in subjects:
        assert subject.about, subject.name
        assert set(subject.install) >= {"Fedora", "Debian-or-Ubuntu", "Arch"}, subject.name


HYPE = re.compile(
    r"\b(awesome|amazing|great job|well done|congratulations|powerful|easy|simply)\b", re.I
)


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_text_has_no_praise_or_hype(level):
    for text in (level.title, level.goal, level.what_changed, *level.hints):
        assert not HYPE.search(text), text


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_a_level_shows_a_wrong_way_too(level):
    assert level.not_solutions, level.id


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_the_id_matches_where_the_file_is(level):
    assert (levels.LEVELS_DIR / level.subject / f"{level.name}.toml").is_file()


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_text_is_clean_and_helps(level):
    for text in (level.title, level.goal, level.brief, *level.hints, level.what_changed):
        assert sanitize(text) == text
    assert len(level.hints) >= verify.MIN_HINTS
    assert level.what_changed and level.bites and level.solutions


@pytest.mark.slow
@needs_sandbox
@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_the_level_really_works(level, tmp_path):
    missing = levels.missing_programs(level)
    if missing:
        pytest.skip(f"needs {', '.join(missing)}")
    if level.backend == "netlab" and not netlab.available():
        pytest.skip("needs a user namespace inside the sandbox")
    why = lab.why_not(level)
    if why:
        pytest.skip(why)
    try:
        assert verify.problems(level, tmp_path) == []
    except netlab.LabUnavailable as exc:
        pytest.skip(str(exc))


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_the_flags_in_its_solutions_are_explained(level):
    # What the flag finder can't read as a flag: a word it isn't sure of, not a missing note.
    allowed = {"git -q", "GIT_SEQUENCE_EDITOR=sed -i '/debug password/d' -i"}
    assert verify.unexplained_flags(level) - allowed == set()


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_a_checkpoint_says_it_is_one(level):
    assert level.checkpoint == level.name.startswith("checkpoint"), level.id


def test_the_links_are_https_and_not_repeated():
    for level in LEVELS:
        urls = [url for _title, url in level.links]
        assert len(urls) == len(set(urls)), level.id
        assert all(url.startswith("https://") for url in urls), level.id
