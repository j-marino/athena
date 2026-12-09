"""The Games page: its footer, its keys, and handing the terminal over to a level."""

import os
import pty
import select
import sys
import time

import pytest
from textual.widgets import OptionList, Static

from athena.core import sandbox
from athena.core.registry import Discovery
from athena.core.tool import Tool
from athena.tools.games import lab, levels, progress
from athena.tools.games.pane import GamesPane
from athena.tui.app import AthenaApp

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")


def games_app(player=None):
    tool = Tool(name="games", title="Games", description="", pane=lambda: GamesPane(player))
    return AthenaApp(Discovery(tools=[tool]))


async def footer(app, pilot):
    # Under load, the footer can take a moment to draw. A blank one isn't a failure yet.
    for _ in range(30):
        text = app.screen._compositor.render_strips()[-1].text
        if text.strip():
            return text
        await pilot.pause(0.1)
    return text


def details(app) -> str:
    return str(app.query_one("#games-text", Static).render())


def status(app) -> str:
    return str(app.query_one("#games-status", Static).render())


async def test_the_footer_keeps_quit_and_shows_the_main_keys_at_100_columns():
    app = games_app()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.2)
        app.query_one("#tool-games").focus()
        await pilot.pause(0.2)
        text = await footer(app, pilot)
        assert "q Quit" in text
        assert "Play" in text and "r Reset" in text and "e Explain" in text


async def test_the_first_level_is_described_without_starting_anything():
    app = games_app()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        assert levels.all_levels()[0].goal in details(app)
        assert list(lab.cache_dir().rglob("*")) == []


async def test_subject_headings_cannot_be_chosen():
    app = games_app()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        listing = app.query_one("#games-list", OptionList)
        assert listing.get_option_at_index(0).disabled
        assert not listing.get_option_at_index(1).disabled


async def test_hints_come_one_at_a_time_and_the_solution_is_on_request():
    app = games_app()
    level = levels.all_levels()[0]
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        app.query_one("#games-list").focus()
        assert level.hints[0] not in details(app)
        await pilot.press("h")
        assert level.hints[0] in details(app) and level.hints[1] not in details(app)
        await pilot.press("h")
        assert level.hints[1] in details(app)
        assert level.solutions[0]["run"][0] not in details(app)
        await pilot.press("s")
        assert level.solutions[0]["run"][0] in details(app)


async def test_an_explanation_waits_until_a_level_is_solved():
    app = games_app()
    level = levels.all_levels()[0]
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        app.query_one("#games-list").focus()
        await pilot.press("e")
        assert "solved" in status(app) and level.bites not in details(app)
        progress.mark_solved(level.id, level.revision, 0)
        await pilot.press("e")
        assert level.bites in details(app)


async def test_next_skips_what_you_have_solved():
    app = games_app()
    first, second = levels.all_levels()[:2]
    progress.mark_solved(first.id, first.revision, 0)
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        app.query_one("#games-list").focus()
        await pilot.press("n")
        assert second.goal in details(app)


async def test_without_a_way_to_suspend_it_says_what_to_run():
    """A test's fake terminal can't be handed over, like a terminal that can't suspend."""
    if not sandbox.available():
        pytest.skip("needs bubblewrap")
    played = []
    app = games_app(played.append)
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        app.query_one("#games-list").focus()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause(0.2)
        assert "athena games play" in status(app) and not played


async def test_with_no_bubblewrap_a_level_can_be_read_but_not_played(monkeypatch):
    monkeypatch.setattr(sandbox, "available", lambda: False)
    played = []
    app = games_app(played.append)
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        app.query_one("#games-list").focus()
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert "bubblewrap" in status(app) and not played
        assert levels.all_levels()[0].goal in details(app)


async def test_setup_does_not_run_on_the_uis_thread(monkeypatch):
    """A level's setup can take a while, and the UI has to stay alive through it."""
    if not sandbox.available():
        pytest.skip("needs bubblewrap")
    import threading

    threads = []
    monkeypatch.setattr(lab, "build", lambda *_a, **_k: threads.append(threading.current_thread()))
    app = games_app(lambda _level: None)
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        app.query_one("#games-list").focus()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause(0.1)
    assert threads and threads[0] is not threading.main_thread()


class Terminal:
    def __init__(self, *arguments):
        self.pid, self.master = pty.fork()
        if self.pid == 0:
            os.environ["TERM"] = "xterm-256color"
            code = f"import sys; sys.argv = ['athena', *{list(arguments)!r}]; "
            code += "from athena.cli import main; main()"
            os.execv(sys.executable, [sys.executable, "-c", code])
        self.seen = ""

    def wait_for(self, text, seconds=30):
        end = time.monotonic() + seconds
        while text not in self.seen:
            assert time.monotonic() < end, f"Never saw {text!r} in:\n{self.seen[-1500:]}"
            if select.select([self.master], [], [], 0.2)[0]:
                try:
                    self.seen += os.read(self.master, 65536).decode("utf-8", "replace")
                except OSError:
                    break

    def type(self, text):
        os.write(self.master, text.encode())

    def close(self):
        try:
            os.close(self.master)
        except OSError:
            pass
        try:
            os.kill(self.pid, 9)
        except OSError:
            pass
        os.waitpid(self.pid, 0)


@needs_sandbox
def test_the_real_tui_hands_over_to_a_level_and_comes_back():
    """Everything a person does, in a real terminal: the page, the lab, and the way back."""
    terminal = Terminal()
    try:
        terminal.wait_for("Games")
        # The sidebar starts on the first page, so move down until Games shows. Group headings
        # are rows too, so this allows for more than the number of pages.
        for _ in range(24):
            if "Levels" in terminal.seen:
                break
            terminal.type("\x1b[B")
            time.sleep(0.4)
            try:
                terminal.wait_for("Levels", seconds=0.5)
            except AssertionError:
                pass
        terminal.wait_for("Levels")
        terminal.type("\r")  # From the sidebar, into the page.
        time.sleep(0.5)
        terminal.seen = ""
        terminal.type("\r")  # Play.
        terminal.wait_for("$ ", seconds=30)
        terminal.type("echo inside-the-lab-$((40 + 2))\r")
        terminal.wait_for("inside-the-lab-42")
        terminal.type("echo $HOME\r")
        terminal.wait_for("/lab")
        terminal.seen = ""
        terminal.type("exit\r")
        terminal.wait_for("Back from the level", seconds=30)
    finally:
        terminal.close()
