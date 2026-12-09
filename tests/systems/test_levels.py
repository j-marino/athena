"""Every shipped level is played for real: its start fails, solutions pass, wrong answers fail.

Each level compiles several times, so these are marked slow. They still run in a plain `pytest`.
Use `-m 'not slow'` while iterating. `athena systems verify` runs the same proof.
"""

import re
import urllib.parse

import pytest

from athena.core.sanitize import sanitize
from athena.tools.systems import checking, levels, verify

LEVELS = levels.all_levels()
IDS = [level.id for level in LEVELS]
BOOK = "https://doc.rust-lang.org/book/"
HYPE = re.compile(
    r"\b(awesome|amazing|great job|well done|congratulations|powerful|easy|simply)\b", re.I
)


def test_there_are_a_good_number_of_levels_with_unique_ids():
    assert 25 <= len(LEVELS) <= 40
    assert len(set(IDS)) == len(IDS)


def test_the_book_is_followed_in_order_with_every_main_chapter_covered():
    subject = levels.subject_info("rust")
    chapters = [level.chapter for level in LEVELS]
    assert set(chapters) == {item.id for item in subject.chapters}
    order = [item.id for item in subject.chapters]
    assert chapters == sorted(chapters, key=order.index)


def test_every_compiler_error_a_level_starts_with_has_a_plain_note():
    errors = levels.subject_info("rust").errors
    for level in LEVELS:
        if level.start_error:
            assert level.start_error in errors, level.id


def test_each_language_says_how_to_get_it_for_each_system():
    for subject in levels.subjects():
        assert subject.about
        assert set(subject.install) >= {"rustup", "Fedora", "Debian-or-Ubuntu", "Arch"}


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_the_data_is_complete_and_reads_properly(level):
    assert verify.data_problems(level, levels.subject_of(level)) == []
    assert (levels.LEVELS_DIR / level.subject / level.chapter / f"{level.name}.toml").is_file()
    assert level.book.startswith(BOOK), level.book
    assert urllib.parse.urlparse(level.book).scheme == "https"
    for text in (level.title, level.goal, *level.hints, level.what_changed):
        assert not HYPE.search(text), text
    for text in (level.title, level.goal, level.brief, *level.hints, level.what_changed):
        assert sanitize(text) == text


@pytest.mark.slow
@pytest.mark.skipif(not checking.can_build(), reason="needs bubblewrap and Rust")
@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_the_level_really_works(level, tmp_path):
    assert verify.problems(level, tmp_path) == []
