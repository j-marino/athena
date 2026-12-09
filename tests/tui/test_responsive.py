"""The TUI keeps up with a held key, and a theme change doesn't restyle hidden pages."""

import asyncio

from textual import events
from textual.widgets import ContentSwitcher, Static

from athena.core.registry import Discovery
from athena.core.tool import Tool
from athena.tui import app as app_module
from athena.tui.app import AthenaApp
from athena.tui.pane import ToolPane


class FakePane(ToolPane):
    DEFAULT_CSS = "FakePane Static { color: $foreground; }"

    def __init__(self, label):
        super().__init__()
        self.label = label

    def compose(self):
        yield Static(self.label, id=f"label-{self.label}")


def tools(*names):
    return Discovery(
        tools=[
            Tool(name=name, title=name.title(), description="", pane=lambda n=name: FakePane(n))
            for name in names
        ]
    )


def current(app):
    return app.query_one("#pages", ContentSwitcher).current


async def send(app, key):
    event = events.Key(key, None)
    event.set_sender(app)
    app._driver.send_message(event)


async def test_a_press_shows_its_page_once_the_highlight_rests():
    app = AthenaApp(tools("a", "b", "c"), owners=[])
    async with app.run_test() as pilot:
        app.query_one("#tools").focus()
        await pilot.press("down")
        await pilot.pause(app_module.SETTLE_SECONDS + 0.1)
        assert current(app) == "tool-b"


async def test_enter_opens_the_highlighted_page_at_once():
    app = AthenaApp(tools("a", "b", "c"), owners=[])
    async with app.run_test() as pilot:
        app.query_one("#tools").focus()
        await pilot.press("down", "enter")
        assert current(app) == "tool-b"


async def test_a_held_key_only_shows_the_page_it_stops_on(monkeypatch):
    names = [chr(ord("a") + index) for index in range(8)]
    app = AthenaApp(tools(*names), owners=[])
    shown = []
    async with app.run_test() as pilot:
        app.query_one("#tools").focus()
        await pilot.pause()
        real = app._show_page

        async def counting(name):
            shown.append(name)
            return await real(name)

        monkeypatch.setattr(app, "_show_page", counting)
        for _ in range(len(names) - 1):
            await send(app, "down")
            await asyncio.sleep(0.03)
        await pilot.pause(app_module.SETTLE_SECONDS + 0.2)
        assert current(app) == "tool-h"
        # Nothing is drawn while the key is held, only the page it stops on.
        assert shown == ["h"]


async def test_a_new_theme_reaches_a_hidden_page_when_it_is_shown():
    app = AthenaApp(tools("a", "b"), owners=[], theme="textual-dark")
    async with app.run_test() as pilot:
        await app._show_page("b")
        await app._show_page("a")
        await pilot.pause()
        label = app.query_one("#label-b", Static)
        dark = label.styles.color
        app.theme = "textual-light"
        await pilot.pause()
        assert "b" in app._stale_pages
        await app._show_page("b")
        await pilot.pause()
        shown = label.styles.color
        assert shown != dark
        assert not app._stale_pages
        # The same colour a full restyle of every page gives.
        app.stylesheet.update(app)
        assert label.styles.color == shown


async def test_a_theme_change_leaves_hidden_pages_alone(monkeypatch):
    app = AthenaApp(tools("a", "b"), owners=[], theme="textual-dark")
    async with app.run_test() as pilot:
        await app._show_page("b")
        await app._show_page("a")
        await pilot.pause()
        restyled = []
        real = app.stylesheet.apply

        def apply(node, *args, **kwargs):
            restyled.append(node)
            return real(node, *args, **kwargs)

        monkeypatch.setattr(app.stylesheet, "apply", apply)
        app.theme = "textual-light"
        await pilot.pause()
        hidden = app._panes["b"][1]
        assert hidden in restyled
        assert not any(node in restyled for node in hidden.query("*"))


async def test_a_page_opened_by_code_shows_at_once():
    app = AthenaApp(tools("a", "b", "c"), owners=[])
    async with app.run_test() as pilot:
        app.query_one("#tools").show_page("c")
        await pilot.pause()
        assert current(app) == "tool-c"
