"""Permanent rule ids: they're kept everywhere a finding travels, and ranking uses them."""

import json
import re
from pathlib import Path

import pytest

from athena.core import isolated
from athena.core.findings import Finding, is_skipped_subfolders, skipped_subfolders, valid_rule
from athena.core.report import contract_finding
from athena.domains.ctf import next_steps
from athena.domains.ctf.progress import Progress, parse, render

ROOT = Path(__file__).resolve().parents[3]
RULE_LITERAL = re.compile(r"""["']((?:ctf|athena)\.[a-z0-9_]+\.[a-z0-9_.]+)["']""")


def clue(title, rule="", path="a.bin"):
    return Finding(path, "clue", "misc", title, "Why it matters.", ("xxd a.bin",), rule=rule)


def test_every_ranked_rule_is_a_valid_id_that_a_check_still_makes():
    made = set()
    for folder in (ROOT / "src", ROOT / "packages"):
        for file in folder.rglob("*.py"):
            if file.name != "next_steps.py":
                made |= set(RULE_LITERAL.findall(file.read_text(encoding="utf-8")))
    for rule in next_steps.RULE_WEIGHTS:
        assert valid_rule(rule), rule
        assert rule in made, f"{rule} is ranked, but no check makes it"


@pytest.mark.parametrize("rule", ["", "ctf.file.disguised", "athena.scan.inside"])
def test_a_rule_id_survives_the_worker(rule):
    data = json.loads(json.dumps(clue("It's really PNG, not JPEG", rule).to_dict()))
    assert isolated.finding_from(data).rule == rule


@pytest.mark.parametrize("rule", ["CTF.Bad", "nodots", "ctf..x", 7, "ctf.x\n", "ctf." + "a" * 90])
def test_a_bad_rule_id_from_the_worker_is_refused(rule):
    data = {**json.loads(json.dumps(clue("x").to_dict())), "rule": rule}
    with pytest.raises(isolated.IsolationError):
        isolated.finding_from(data)


def test_progress_keeps_rule_ids_and_drops_damaged_ones():
    progress = Progress("ctf", "/c", "")
    progress.findings += [clue("It's really PNG, not JPEG", "ctf.file.disguised"), clue("Plain")]
    loaded = parse(render(progress), "ctf")
    assert [f.rule for f in loaded.findings] == ["ctf.file.disguised", ""]
    damaged = render(progress).replace("rule: ctf.file.disguised", "rule: 'Not An Id!'")
    assert [f.rule for f in parse(damaged, "ctf").findings] == ["", ""]


def test_a_finding_with_a_rule_id_is_not_marked_provisional():
    data = contract_finding(clue("It's really PNG, not JPEG", "ctf.file.disguised"), "ctf")
    assert data["rule"] == "ctf.file.disguised" and "rule_stability" not in data
    assert data["id"].startswith("ctf.file.disguised:")
    old = contract_finding(clue("It's really PNG, not JPEG"), "ctf")
    assert old["rule"] == "ctf.clue" and old["rule_stability"] == "provisional"


def test_rewording_a_title_does_not_change_its_rank():
    reworded = clue("This file pretends to be something else", "ctf.file.disguised")
    plain = clue("Some strings", path="b.bin")
    assert next_steps.plan([plain, reworded]).steps[0] is reworded


def test_text_a_challenge_put_in_a_title_cannot_raise_its_rank():
    # An HTML comment ranks as a web clue, even if it says "encrypted" or "passphrase".
    comment = clue("HTML comment: the passphrase is encrypted", "ctf.web.html_comment", "/")
    history = clue("Its history has 3 commits", "ctf.git.history", "repo")
    assert next_steps.plan([comment, history]).steps == [history, comment]
    without_rule = clue("HTML comment: the passphrase is encrypted", path="/")
    assert next_steps._weight(without_rule) == 9
    assert next_steps._weight(comment) == 7


def test_the_flag_route_uses_the_rule_for_a_disguised_file():
    flag = Finding("a.jpg!inner.txt", "flag", "misc", "flag{x}", "Found as plain text.")
    disguised = clue("It's really a ZIP archive, not JPEG", "ctf.file.disguised", "a.jpg")
    assert next_steps.route(flag, [disguised]).startswith("a.jpg is really a ZIP archive")
    other = clue("It's really a ZIP archive, not JPEG", "ctf.file.embedded", "a.jpg")
    assert not next_steps.route(flag, [other]).startswith("a.jpg is really")


def test_the_skipped_subfolders_tip_is_known_by_its_rule_and_by_old_titles():
    tip = skipped_subfolders(2, ["a", "b"])
    assert tip.rule == "athena.scan.skipped_subfolders" and is_skipped_subfolders(tip)
    old = Finding("", "tip", "misc", tip.title, tip.detail)
    assert is_skipped_subfolders(old)
    assert not is_skipped_subfolders(Finding("", "tip", "misc", tip.title, "", rule="ctf.x.y"))
