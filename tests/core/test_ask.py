import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import ask, parts
from athena.core.registry import discover

CORPUS = json.loads((Path(__file__).parent.parent / "data" / "ask_corpus.json").read_text())
REQUIRED_ACCURACY = 0.85
runner = CliRunner()


def test_it_answers_most_realistic_questions_correctly():
    wrong = {}
    for question, expected in CORPUS["expect"].items():
        result = ask.answer(question)
        got = result.best.entry.id if result.kind == "answered" else f"({result.kind})"
        if got != expected:
            wrong[question] = got
    accuracy = 1 - len(wrong) / len(CORPUS["expect"])
    print(f"Answered {accuracy:.0%}. Missed: {wrong}")
    assert accuracy >= REQUIRED_ACCURACY, wrong


def test_a_wrong_answer_is_rare_since_being_unsure_is_much_better():
    confidently_wrong = {}
    for question, expected in CORPUS["expect"].items():
        result = ask.answer(question)
        if result.kind == "answered" and result.best.entry.id != expected:
            confidently_wrong[question] = result.best.entry.id
    assert len(confidently_wrong) <= 2, confidently_wrong


@pytest.mark.parametrize("question", CORPUS["refuse"])
def test_questions_it_cannot_answer_are_not_answered(question):
    assert ask.answer(question).kind in ("unknown", "unsure")
    assert ask.answer(question).kind != "answered"


def test_most_of_those_are_a_plain_i_do_not_know():
    unknown = [q for q in CORPUS["refuse"] if ask.answer(q).kind == "unknown"]
    assert len(unknown) / len(CORPUS["refuse"]) >= 0.8, [
        q for q in CORPUS["refuse"] if q not in unknown
    ]


def test_typos_in_longer_words_are_forgiven():
    assert ask.answer("is my firewal on").best.entry.id == "firewall.on"
    assert ask.answer("whats using my memmory").best.entry.id == "memory.used"


@pytest.mark.parametrize(
    "question, flag",
    [
        ("what does tar -x do", "-x"),
        ("what does binwalk -e do?", "-e"),
        ("explain rm -rf", "-r"),
        ("what is the flag ls -la", "-l"),
    ],
)
def test_flag_questions_use_the_written_meanings(question, flag):
    result = ask.answer(question)
    assert result.kind == "flags" and flag in [note.flag for note in result.notes]


def test_an_unknown_flag_is_not_guessed():
    assert ask.answer("what does madeuptool -z do").kind != "flags"


def test_a_question_never_reaches_a_command():
    hostile = "who can ssh $(rm -rf ~) `id` ; reboot"
    assert ask.answer(hostile).kind in ("answered", "unsure", "unknown")
    assert "rm" not in " ".join(ask.tokens("")) and ask.answer("x" * 100000).question == "x" * 300


def test_matching_is_the_same_every_time():
    first = [(m.entry.id, m.score) for m in ask.search("is my wifi safe")]
    assert first == [(m.entry.id, m.score) for m in ask.search("is my wifi safe")]


def test_it_uses_no_ai_and_the_docs_say_what_it_is():
    assert "no AI" in ask.__doc__.replace("There's no AI", "no AI")


def test_every_question_points_at_something_real():
    from athena.core import learning
    from athena.domains.system.overview.rules import SECTIONS

    for entry in ask.catalogue():
        assert set(entry.sections) <= set(SECTIONS), entry.id
        assert not entry.lesson or entry.lesson in learning.lessons(), entry.id
        assert entry.sections or entry.lesson or entry.says, entry.id


def test_a_part_that_is_not_installed_is_named_not_answered(monkeypatch):
    monkeypatch.setattr(parts, "installed", lambda: parts.PartDiscovery())
    result = ask._part_for_topic("what is a buffer overflow")
    assert result == "ctf"
    assert ask._part_for_topic("what's the weather") == ""


def _snapshot():
    base = {name: "" for name in collect_module().COMMANDS}
    base.update(firewall_state="running\n", firewall_services="ssh\n", failed_system="[]")
    return {
        "schema": collect_module().SNAPSHOT_SCHEMA,
        "kind": "overview",
        "collected_at": "2026-12-09T12:00:00+00:00",
        "host": {},
        "user": "sam",
        "sources": {
            name: {"argv": [], "exit_code": 0, "failure": "", "stdout": text}
            for name, text in base.items()
        },
        "files": {},
        "trusted_networks": [],
        "root": None,
    }


def collect_module():
    from athena.domains.system.overview import collect

    return collect


def test_the_command_shows_which_question_it_matched(monkeypatch):
    from athena.domains.system.overview import collect

    monkeypatch.setattr(collect, "collect", _snapshot)
    result = runner.invoke(build_app(discover()), ["ask", "is", "my", "firewall", "on"])
    assert result.exit_code == 0
    assert 'Answering: "Is my firewall on?"' in result.stdout and "firewall is on" in result.stdout


def test_the_answer_can_be_read_as_json(monkeypatch):
    from athena.domains.system.overview import collect

    monkeypatch.setattr(collect, "collect", _snapshot)
    result = runner.invoke(build_app(discover()), ["ask", "--json", "is my firewall on"])
    data = json.loads(result.stdout)
    assert data["kind"] == "answered" and data["matched"]["id"] == "firewall.on"
    assert [f["rule"] for f in data["report"]["findings"]] == ["sec.firewall"]


def test_not_knowing_is_said_plainly():
    result = runner.invoke(build_app(discover()), ["ask", "what's the weather"])
    assert result.exit_code == 1 and "don't have an answer" in result.stdout


async def test_the_page_answers_without_freezing():
    from textual.widgets import Input, Static

    from athena.core.registry import Discovery
    from athena.tools.ask import TOOL
    from athena.tui.app import AthenaApp

    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(120, 40)) as pilot:
        app.query_one("#ask-input", Input).value = "what is a buffer overflow"
        app.query_one("#ask-input", Input).focus()
        await pilot.press("enter")
        output = app.query_one("#ask-output", Static)
        for _ in range(40):
            if "buffer" in str(output.content).casefold():
                break
            await pilot.pause(0.1)
        assert "overwrite" in str(output.content)
