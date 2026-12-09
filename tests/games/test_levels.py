"""Every shipped level is played for real: doing nothing fails, and each solution solves it."""

import pytest

from athena.core import sandbox
from athena.core.sanitize import sanitize
from athena.tools.games import levels, netlab, verify

LEVELS = levels.all_levels()
needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
IDS = [level.id for level in LEVELS]


def test_there_are_the_first_eight_git_levels():
    assert len([level for level in LEVELS if level.subject == "git"]) >= 8
    assert len(set(IDS)) == len(IDS)


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_the_id_matches_where_the_file_is(level):
    assert (levels.LEVELS_DIR / level.subject / f"{level.name}.toml").is_file()


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_text_is_clean_and_helps(level):
    for text in (level.title, level.goal, level.brief, *level.hints, level.what_changed):
        assert sanitize(text) == text
    assert len(level.hints) >= verify.MIN_HINTS
    assert level.what_changed and level.bites and level.solutions


@needs_sandbox
@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_the_level_really_works(level, tmp_path):
    missing = levels.missing_programs(level)
    if missing:
        pytest.skip(f"needs {', '.join(missing)}")
    if level.backend == "netlab" and not netlab.available():
        pytest.skip("needs a user namespace inside the sandbox")
    assert verify.problems(level, tmp_path) == []


@pytest.mark.parametrize("level", LEVELS, ids=IDS)
def test_the_flags_in_its_solutions_are_explained(level):
    allowed = {
        "git --allow-empty",
        "git -q",
        "git --format",
        "git -g",
        "git --worktree",
        "git --staged",
        "grep -v",
        "head -1",
        "cut -d",
        "cut -f1",
        "git -qm",
        "GIT_SEQUENCE_EDITOR=sed -i '/debug password/d' -i",
    }
    assert verify.unexplained_flags(level) - allowed == set()
