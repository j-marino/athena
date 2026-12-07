from textual.widgets import Static

from athena.core import recipes
from athena.core.registry import Discovery
from athena.core.terminal import Command
from athena.tools.ctf import TOOL as CTF
from athena.tui.app import AthenaApp
from athena.tui.suggestions import SuggestionList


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


async def test_terminal_commands_bring_suggestions_to_the_assistant(tmp_path):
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


async def test_a_suggested_recipe_can_be_saved(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\x00binary")
    commands = [
        Command("1", 0, str(tmp_path), "file a.bin"),
        Command("1", 0, str(tmp_path), "xxd a.bin"),
    ]
    app = AthenaApp(
        Discovery(tools=[CTF]),
        assist=True,
        watcher=no_clipboard,
        terminal_watcher=lambda: FakeWatcher(commands),
    )
    async with app.run_test(size=(140, 40)) as pilot:
        panel_list = app.query_one("#assistant-suggestions", SuggestionList)
        assert await wait_for(
            pilot, lambda: any(s.action == "save_recipe" for s in panel_list._suggestions)
        )
        save = next(s for s in panel_list._suggestions if s.action == "save_recipe")
        app._save_recipe(save.payload)
        await pilot.pause()
        await pilot.press(*("\b" * 20))
        await pilot.press("ctrl+a")
        app.screen.query_one("Input").value = "ctf/my-bin-steps"
        await pilot.press("enter")
        await pilot.pause()
    saved = recipes.user_dir() / "ctf" / "my-bin-steps.sh"
    assert saved.exists() and "xxd {file}" in saved.read_text()
