import pytest
from textual.widgets import Button, Label, Static

from athena.core import cli_assist, sandbox
from athena.core.registry import Discovery
from athena.core.terminal import Command
from athena.tools.ctf import TOOL as CTF
from athena.tui.app import AthenaApp
from athena.tui.assistant import RunDialog
from athena.tui.suggestions import SuggestionList


@pytest.fixture(autouse=True)
def ctf_ideas_on():
    """CTF ideas start off. These tests use CTF ideas, so they turn them on, as a person would."""
    cli_assist.set_ideas("ctf", True)


def text_of(suggestions):
    return str(suggestions.query_one(".suggestion-preview", Static).content)


class FakeWatcher:
    def __init__(self, commands):
        self._commands = list(commands)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        pass

    def read(self):
        found, self._commands = self._commands, []
        return found


async def no_clipboard():
    if False:
        yield


async def wait_for(pilot, condition, tries=40):
    for _ in range(tries):
        if condition():
            return True
        await pilot.pause(0.1)
    return False


async def test_terminal_commands_bring_suggestions_to_the_assistant(tmp_path, monkeypatch):
    # Without this, a machine lacking steghide gets an install hint ahead of the suggestion.
    monkeypatch.setattr("shutil.which", lambda name, *_a, **_k: f"/usr/bin/{name}")
    commands = [Command("1", 1, str(tmp_path), "steghide extract -sf pic.jpg")]
    app = AthenaApp(
        Discovery(tools=[CTF]),
        assist=True,
        watcher=no_clipboard,
        terminal_watcher=lambda: FakeWatcher(commands),
    )
    async with app.run_test(size=(140, 40)) as pilot:
        text = app.query_one("#assistant-text", Static)
        assert await wait_for(pilot, lambda: "steghide" in str(text.content))
        assert "Ran (exit 1)" in str(text.content)
        shown = app.query_one("#assistant-suggestions", SuggestionList)._suggestions
        assert shown[0].payload.startswith("stegseek pic.jpg")


def _app(commands):
    return AthenaApp(
        Discovery(tools=[CTF]),
        assist=True,
        watcher=no_clipboard,
        terminal_watcher=lambda: FakeWatcher(commands),
    )


async def test_the_run_button_runs_a_script_in_the_sandbox(tmp_path):
    if not sandbox.available():
        pytest.skip("needs bubblewrap")
    (tmp_path / "a.bin").write_bytes(b"\x00flag{from_the_button}\x00")
    app = _app([Command("1", 0, str(tmp_path), "strings a.bin")])
    async with app.run_test(size=(140, 40)) as pilot:
        shown = app.query_one("#assistant-suggestions", SuggestionList)
        assert await wait_for(pilot, lambda: bool(shown._suggestions))
        button = shown.query_one("#suggestion-run", Button)
        assert button.display
        assert "Press Run" in text_of(shown)
        # It has to be laid out before a click can land on it.
        assert await wait_for(pilot, lambda: bool(button.region.area))
        await pilot.click(button)
        assert await wait_for(pilot, lambda: isinstance(app.screen, RunDialog))
        output = app.screen.query_one("#run-output", Static)
        assert await wait_for(pilot, lambda: "flag{from_the_button}" in str(output.content))
        status = app.screen.query_one("#run-status", Label)
        assert await wait_for(pilot, lambda: "Finished" in str(status.content))
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, RunDialog)


async def test_a_copy_only_idea_has_no_button_and_says_why(tmp_path):
    app = _app([Command("1", 0, str(tmp_path), "nc example.test 1337")])
    async with app.run_test(size=(140, 40)) as pilot:
        shown = app.query_one("#assistant-suggestions", SuggestionList)
        assert await wait_for(pilot, lambda: bool(shown._suggestions))
        assert not shown.query_one("#suggestion-run", Button).display
        assert "won't run this one" in text_of(shown)
        shown.action_run()
        await pilot.pause()
        assert not isinstance(app.screen, RunDialog)


async def test_nothing_runs_until_a_person_presses_run(tmp_path, monkeypatch):
    (tmp_path / "a.bin").write_bytes(b"\x00text\x00")
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: pytest.fail("It ran by itself."))
    app = _app([Command("1", 0, str(tmp_path), "strings a.bin")])
    async with app.run_test(size=(140, 40)) as pilot:
        shown = app.query_one("#assistant-suggestions", SuggestionList)
        assert await wait_for(pilot, lambda: bool(shown._suggestions))
        await pilot.pause(0.5)


async def test_a_challenge_folder_gets_the_ctf_tip_last_while_ctf_ideas_are_off(tmp_path_factory):
    cli_assist.set_ideas("ctf", False)
    folder = tmp_path_factory.mktemp("place")
    (folder / "flag.txt").write_text("")
    app = _app([Command("1", 0, str(folder), "ls"), Command("1", 0, str(folder), "ls -l")])
    async with app.run_test(size=(140, 40)) as pilot:
        shown = app.query_one("#assistant-suggestions", SuggestionList)
        text = app.query_one("#assistant-text", Static)
        assert await wait_for(pilot, lambda: "ls -l" in str(text.content))
        # The second ls in the same folder doesn't repeat it.
        assert all("Tip" not in item.title for item in shown._suggestions)
    app = _app([Command("1", 0, str(folder), "ls")])
    async with app.run_test(size=(140, 40)) as pilot:
        shown = app.query_one("#assistant-suggestions", SuggestionList)
        assert await wait_for(pilot, lambda: bool(shown._suggestions))
        assert shown._suggestions[-1].payload == "athena assist ideas ctf on"
