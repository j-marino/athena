
"""What a level says while it's played: near misses, answers, and how much detail it gives."""

import os

import pytest

from athena.core import sandbox, settings
from athena.tools.games import lab, levels, play, progress

pytestmark = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
WRONG_BRANCH = "git/wrong-branch"

ANSWER_LEVEL = """
format = 1
id = "test/count"
title = "Count them"
goal = "Say how many"
brief = "A longer description."
[setup]
script = '''
n=$((RANDOM % 50 + 10))
seq "$n" > numbers.txt
echo "$n" > "$ATHENA_SECRET/answer"
'''
[[checks]]
type = "answer"
[[feedback]]
when = { type = "file.absent", path = "numbers.txt" }
says = "numbers.txt has gone."
[hints]
steps = ["a", "b", "c"]
[[solutions]]
why = "Count the lines."
run = ['game answer "$(wc -l < numbers.txt)"']
[[not_solutions]]
why = "Guessing."
run = ["game answer 1"]
[explain]
what_changed = "Nothing changed."
bites = "Careful."
"""


def session_at(level, root):
    lab.build(level, root)
    return play.Play(level, root)


def test_a_near_miss_shows_as_soon_as_the_state_matches_and_only_once(tmp_path):
    level = levels.get(WRONG_BRANCH)
    session = session_at(level, tmp_path)
    assert session.handle("ran 1 git status") == ""
    lab.run_commands(level, ["git branch feature/login"], tmp_path)
    assert "main still has the login commit" in session.handle("ran 2 git branch feature/login")
    # The same wrong state isn't repeated after every command that follows.
    assert session.handle("ran 3 git log") == ""
    assert "main still has" in session.handle("game check")


def test_a_near_miss_can_change_and_then_the_level_is_solved(tmp_path):
    level = levels.get(WRONG_BRANCH)
    session = session_at(level, tmp_path)
    lab.run_commands(level, ["git reset --hard HEAD~1"], tmp_path)
    assert "try git reflog" in session.handle("ran 1 git reset --hard HEAD~1")
    lab.run_commands(level, ["git branch feature/login ORIG_HEAD"], tmp_path)
    assert "Solved" in session.handle("ran 2 git branch feature/login ORIG_HEAD")
    assert session.handle("ran 3 git log") == ""


def test_check_says_how_far_along_you_are(tmp_path):
    session = session_at(levels.get(WRONG_BRANCH), tmp_path)
    assert "of 4 conditions" in session.handle("game check")


def test_an_answer_level_only_passes_on_the_right_answer(tmp_path):
    level = levels.parse(ANSWER_LEVEL)
    session = session_at(level, tmp_path)
    assert "That's not it" in session.handle("game answer 1")
    assert not session.solved_now
    count = lab.run_commands(level, ["wc -l < numbers.txt"], tmp_path).output.strip()
    assert "Solved" in session.handle(f"game answer {count}")
    assert progress.is_solved(level.id)


def test_an_answer_level_says_it_wants_an_answer(tmp_path):
    session = session_at(levels.parse(ANSWER_LEVEL), tmp_path)
    assert "game answer" in session.handle("game check")
    assert "Say what you found" in session.handle("game answer")


def test_the_answer_is_not_where_the_learner_can_read_it(tmp_path):
    level = levels.parse(ANSWER_LEVEL)
    lab.build(level, tmp_path)
    output = lab.run_commands(
        level,
        [f"cat {sandbox.LAB_SECRET_DIR}/answer; ls -la {sandbox.LAB_SECRET_DIR}; ls -la /lab"],
        tmp_path,
    ).output
    assert "No such file" in output
    assert "answer" not in output.split("total")[-1]


def test_full_detail_is_the_default_and_gives_all_four_blocks():
    level = levels.get(WRONG_BRANCH)
    assert play.detail() == "full"
    text = play.solved_text(level, ["git branch feature/login"])
    assert "What changed" in text and "What you ran" in text
    assert "Another way" in text and "Where this bites" in text


def test_goal_detail_keeps_it_short_and_explain_still_works(tmp_path):
    level = levels.get(WRONG_BRANCH)
    settings.set_value(play.DETAIL_SETTING, "goal")
    text = play.solved_text(level, ["git branch feature/login"])
    assert "Solved" in text and "game explain" in text and "What changed" not in text
    assert level.bites in play.Play(level, tmp_path).handle("game explain")


def test_a_bad_detail_setting_falls_back():
    settings.set_value(play.DETAIL_SETTING, "something else")
    assert play.detail() == "full"


def test_the_brief_shows_the_first_time_only(tmp_path):
    level = levels.parse(ANSWER_LEVEL)
    assert "A longer description." in play.opening_text(level, tmp_path)
    lab.build(level, tmp_path)
    assert "A longer description." not in play.opening_text(level, tmp_path)


def test_goal_detail_never_shows_the_brief_by_itself(tmp_path):
    settings.set_value(play.DETAIL_SETTING, "goal")
    level = levels.parse(ANSWER_LEVEL)
    assert "A longer description." not in play.opening_text(level, tmp_path)
    assert "A longer description." in play.Play(level, tmp_path).handle("game brief")


def test_a_saved_run_of_an_older_revision_offers_a_reset(tmp_path):
    level = levels.parse(ANSWER_LEVEL)
    lab.build(level, tmp_path)
    assert not lab.changed_since_start(level, tmp_path)
    changed = levels.parse(ANSWER_LEVEL.replace("format = 1", "format = 1\nrevision = 2"))
    assert lab.changed_since_start(changed, tmp_path)
    assert any(
        "game reset" in line and "changed" in line for line in play.opening_text(changed, tmp_path)
    )


def test_commands_never_reach_the_progress_file(tmp_path):
    level = levels.parse(ANSWER_LEVEL)
    session = session_at(level, tmp_path)
    session.handle("ran 1 cat a-very-recognisable-command")
    count = lab.run_commands(level, ["wc -l < numbers.txt"], tmp_path).output.strip()
    session.handle(f"game answer {count}")
    assert "recognisable" not in progress.progress_file().read_text()


def test_the_blocks_after_solving_can_be_stepped_through():
    level = levels.get("git/wrong-branch")
    text = play.solved_text(level, ["git branch feature/login"])
    assert play.PAGE in text
    assert not text.rstrip().endswith(play.PAGE)


def test_enter_shows_the_next_block_and_any_other_key_skips_to_the_shell():
    reading, writing = os.pipe()
    pager = play._Pager(writing)
    pager.start(f"one\n{play.PAGE}\ntwo\n{play.PAGE}\nthree")
    assert pager.active
    assert b"one" in os.read(reading, 4096)
    assert pager.key(b"\r") == b""
    assert b"two" in os.read(reading, 4096)
    assert pager.key(b"exit\n") == b"exit\n"
    assert not pager.active
    # The shell is told the reply has ended, and the last block isn't shown.
    said = os.read(reading, 4096)
    assert play.END.encode() in said and b"three" not in said


def test_a_reply_with_no_pauses_ends_at_once():
    reading, writing = os.pipe()
    pager = play._Pager(writing)
    pager.start("just this")
    assert not pager.active
    said = os.read(reading, 4096)
    assert b"just this" in said and play.END.encode() in said


def test_a_level_can_say_what_is_behind_a_wrong_answer(tmp_path):
    from dataclasses import replace

    level = replace(levels.get("git/wrong-branch"), wrong_answer="Count the merges too.")
    assert play.level_wrong_answer(level) == "Count the merges too."
    assert "not it" in play.level_wrong_answer(levels.get("git/wrong-branch"))


def test_links_show_after_solving_and_in_the_explanation():
    from dataclasses import replace

    link = ("Pro Git", "https://git-scm.com/book")
    level = replace(levels.get("git/wrong-branch"), links=(link,))
    assert "https://git-scm.com/book" in play.solved_text(level, [])
    assert "https://git-scm.com/book" in play.explain_text(level)
