"""The Systems page: its footer, its keys, and running checks without freezing."""

import pytest
from textual.widgets import OptionList, Static

from athena.core.registry import Discovery
from athena.core.tool import Tool
from athena.tools.systems import checking, levels
from athena.tools.systems.pane import PictureScreen, SystemsPane
from athena.tui.app import AthenaApp


def systems_app():
    tool = Tool(name="systems", title="Systems", description="", pane=SystemsPane)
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
    return str(app.query_one("#systems-text", Static).render())


def status(app) -> str:
    return str(app.query_one("#systems-status", Static).render())


async def choose(app, pilot, level_id):
    pane = app.query_one(SystemsPane)
    app.query_one(OptionList).highlighted = pane._choices.index(level_id)
    await pilot.pause()


async def test_q_quit_stays_visible_at_100_columns_on_the_page_and_the_picture():
    app = systems_app()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert "q Quit" in await footer(app, pilot)
        await choose(app, pilot, "rust/moved-string")
        await pilot.press("v")
        await pilot.pause()
        assert isinstance(app.screen, PictureScreen)
        assert "q Quit" in await footer(app, pilot)


async def test_a_picture_steps_forwards_and_back_and_fits_on_its_screen():
    app = systems_app()
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await choose(app, pilot, "rust/moved-string")
        await pilot.press("v")
        await pilot.pause()
        text = lambda: str(app.screen.query_one("#picture-text", Static).render())  # noqa: E731
        assert "Step 1 of 3" in text()
        await pilot.press("right")
        assert "Step 2 of 3" in text()
        await pilot.press("left", "left")
        assert "Step 1 of 3" in text()
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, PictureScreen)


async def test_hints_come_one_at_a_time_and_a_level_shows_its_goal():
    app = systems_app()
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        level = levels.get("rust/moved-string")
        await choose(app, pilot, level.id)
        assert "record_login" in details(app)
        await pilot.press("h")
        assert "Hint 1 of" in details(app) and "Hint 2 of" not in details(app)
        await pilot.press("h")
        assert "Hint 2 of" in details(app)


async def test_explanations_wait_until_it_is_solved():
    app = systems_app()
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await choose(app, pilot, "rust/moved-string")
        await pilot.press("e")
        assert "Explanations are for levels" in status(app)


async def test_reset_takes_two_presses():
    from athena.tools.systems import workspace

    level = levels.get("rust/first-fix")
    workspace.start(level, levels.subject_of(level))
    app = systems_app()
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await choose(app, pilot, level.id)
        await pilot.press("r")
        assert "Press r again" in status(app)
        assert workspace.exists(level)


@pytest.mark.skipif(not checking.can_build(), reason="needs bubblewrap and Rust")
async def test_a_check_runs_in_a_worker_and_shows_the_real_error():
    app = systems_app()
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await choose(app, pilot, "rust/first-fix")
        await pilot.press("c")
        # The page answers while the compiler runs, because it's in a worker.
        assert "Checking" in status(app)
        await pilot.press("down", "up")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "E0425" in details(app)
