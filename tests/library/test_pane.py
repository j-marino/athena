import pytest
from textual.widgets import Input, OptionList

from athena.core.registry import Discovery
from athena.tools.lib import TOOL, ops
from athena.tools.lib.pane import LibraryPane
from athena.tui.app import AthenaApp
from athena.tui.widgets import ConfirmDialog, PromptDialog


async def wait_for(pilot, test):
    for _ in range(100):
        if test():
            return
        await pilot.pause(0.03)
    assert test()


def detail(app):
    return str(app.query_one("#lib-text").visual)


def count(app):
    return app.query_one("#lib-list", OptionList).option_count


def record(kind, title, **extra):
    return ops.record(kind, title, force=True, **extra)["id"]


@pytest.fixture
def app(project):
    return AthenaApp(Discovery(tools=[TOOL]))


async def test_an_empty_library_says_how_to_start(app):
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_for(pilot, lambda: "No notes yet" in detail(app))
        app.query_one(LibraryPane).focus()
        for key in "vdgc":
            await pilot.press(key)
        assert len(app.screen_stack) == 1


async def test_filters_search_and_links(app):
    first = record("attempt", "Reloading [red]wifi[/red] hangs", outcome="dead_end", avoid="Don't")
    record("finding", "Disk fills from logs", related=[first])
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_for(pilot, lambda: count(app) == 2)
        pane = app.query_one(LibraryPane)
        pane.focus()
        await pilot.press("f")
        assert count(app) == 1 and "[red]wifi[/red]" in detail(app)
        await pilot.press("g")
        await wait_for(pilot, lambda: "Disk fills" in detail(app))
        assert count(app) == 2
        await pilot.press("slash")
        app.query_one("#lib-search", Input).value = "logs disk"
        await wait_for(pilot, lambda: count(app) == 1)
        await pilot.press("escape")
        await wait_for(pilot, lambda: count(app) == 2)


async def test_trusting_covers_only_the_text_on_screen(app):
    entry = record("finding", "Disk fills from logs", summary="Journal is 4 GB.")
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_for(pilot, lambda: count(app) == 1)
        app.query_one(LibraryPane).focus()
        item = ops.browse()[0][0]
        file = item.library.root / item.relpath
        original = file.read_bytes()
        file.write_bytes(original.replace(b"4 GB", b"9 GB"))
        await pilot.press("v")
        await wait_for(pilot, lambda: "9 GB" in detail(app))
        assert not ops.show(entry)[0].trusted
        await pilot.press("v")
        await wait_for(pilot, lambda: ops.show(entry)[0].trusted)


async def test_demote_asks_why_and_sync_asks_first(app, monkeypatch):
    entry = record("finding", "Disk fills from logs")
    monkeypatch.setattr(ops, "sync", lambda: pytest.fail("it synced"))
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_for(pilot, lambda: count(app) == 1)
        app.query_one(LibraryPane).focus()
        await pilot.press("d")
        await wait_for(pilot, lambda: isinstance(app.screen, PromptDialog))
        await pilot.press(*"wrong", "enter")
        await wait_for(pilot, lambda: ops.show(entry)[0].demotes == 1)
        await pilot.press("s")
        await wait_for(pilot, lambda: isinstance(app.screen, ConfirmDialog))
        await pilot.press("n")
        await wait_for(pilot, lambda: len(app.screen_stack) == 1)
