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


async def test_files_that_could_not_be_read_are_shown(app, project):
    record("finding", "Good one")
    item = ops.browse()[0][0]
    good = item.library.root / item.relpath
    good.with_name("odd[b].md").write_text('---json\n{"schema": "athena.entry/1"}\n---\nx')
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_for(pilot, lambda: count(app) == 1)
        assert app.query_one("#lib-strip").border_subtitle == "1 file could not be read"
        assert "odd[b].md: unknown kind" in detail(app)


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


async def test_the_map_shows_links_and_moves_the_same_note(app):
    first = record("attempt", "Reloading [red]wifi[/red] hangs", outcome="dead_end", avoid="Don't")
    record("finding", "Disk fills from logs", related=[first])
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_for(pilot, lambda: count(app) == 2)
        app.query_one(LibraryPane).focus()
        await pilot.press("m")
        rows = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
        assert "Dead ends (1)" in rows and "Findings (1)" in rows
        assert "related to ? Reloading [red]wifi[/red]" in rows
        assert "2 not read yet" in rows and "1 dead ends" in rows
        for title in ("wifi", "Disk fills"):
            while title not in detail(app) or app.query_one("#lib-map").cursor_line < 2:
                await pilot.press("down")
        ids = [item.entry.id for item in ops.browse()[0] if "Disk" in item.entry.title]
        await pilot.press("v")
        await wait_for(pilot, lambda: ops.show(ids[0])[0].trusted)
        await pilot.press("m")
        assert app.query_one("#lib-list").has_focus
