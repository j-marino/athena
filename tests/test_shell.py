from textual import events
from textual._xterm_parser import XTermParser
from textual.widgets import ContentSwitcher, Input, OptionList, Static

from athena.core.registry import Discovery
from athena.core.tool import Tool
from athena.tui.app import SETTLE_SECONDS, AthenaApp
from athena.tui.pane import ToolPane
from athena.tui.sidebar import Sidebar


class FakePane(ToolPane):
    BINDINGS = [("x", "mark", "Mark")]
    marked = 0

    def __init__(self, label):
        super().__init__()
        self.label = label

    def compose(self):
        yield Static(self.label)

    def action_mark(self):
        self.marked += 1


def fake_tool(name):
    return Tool(name=name, title=name.title(), description="", pane=lambda: FakePane(name))


def current_page(app):
    return app.query_one("#pages", ContentSwitcher).current


async def rested(pilot, app, page):
    """Wait for a page shown by key. The sidebar waits SETTLE_SECONDS for the highlight to rest,
    then builds the page, so a key alone never switches it at once. Checking right after the
    key raced that timer, and failed whenever the key's own handling took under 0.1 s."""
    for _ in range(int(3 / (SETTLE_SECONDS / 4))):
        if current_page(app) == page:
            return
        await pilot.pause(SETTLE_SECONDS / 4)
    assert current_page(app) == page


async def test_first_tool_opens_focused_and_its_keys_work():
    app = AthenaApp(Discovery(tools=[fake_tool("alpha"), fake_tool("beta")]))
    async with app.run_test() as pilot:
        assert current_page(app) == "tool-alpha"
        await pilot.press("x")
        assert app.query_one("#tool-alpha", FakePane).marked == 1


async def test_sidebar_switches_tools_and_enter_moves_into_the_tool():
    app = AthenaApp(Discovery(tools=[fake_tool("alpha"), fake_tool("beta")]))
    async with app.run_test() as pilot:
        app.query_one("#tools", OptionList).focus()
        await pilot.press("down")
        await rested(pilot, app, "tool-beta")
        await pilot.press("enter")
        assert app.focused is app.query_one("#tool-beta")
        await pilot.press("x")
        assert app.query_one("#tool-beta", FakePane).marked == 1
        assert app.query_one("#tool-alpha", FakePane).marked == 0


async def test_tool_without_a_pane_is_left_out_of_the_sidebar():
    cli_only = Tool(name="cli", title="CLI", description="")
    app = AthenaApp(Discovery(tools=[cli_only, fake_tool("alpha")]))
    async with app.run_test():
        assert app.query_one("#tools", OptionList).option_count == 1


async def test_failing_pane_does_not_stop_other_tools():
    def broken():
        raise RuntimeError("no pane today")

    bad = Tool(name="bad", title="Bad", description="", pane=broken)
    app = AthenaApp(Discovery(tools=[bad, fake_tool("alpha")]))
    async with app.run_test():
        assert current_page(app) == "tool-alpha"
        assert any("no pane today" in n.message for n in app._notifications)


async def test_load_failures_are_reported():
    app = AthenaApp(Discovery(tools=[fake_tool("alpha")], failures={"broken": "ImportError: x"}))
    async with app.run_test():
        assert any("broken" in n.message for n in app._notifications)


async def test_no_tools_still_starts():
    app = AthenaApp(Discovery())
    async with app.run_test():
        assert app.query_one("#tools", OptionList).option_count == 0


async def test_real_tools_load_into_the_shell():
    app = AthenaApp()
    async with app.run_test(size=(100, 30)) as pilot:
        sidebar = app.query_one("#tools", Sidebar)
        assert {"osint", "screen"} <= set(sidebar.page_names())
        sidebar.show_page("screen")
        await pilot.pause()
        assert current_page(app) == "tool-screen"
        app.query_one("#tool-screen").focus()
        await pilot.press("o")
        assert app.query_one("#ocr-toggle").value is True


async def test_every_real_tab_keeps_quit_in_the_footer_at_a_normal_width():
    app = AthenaApp()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.2)

        async def footer():
            # Under load, the footer can take a moment to draw. A blank one isn't a failure yet.
            for _ in range(30):
                text = app.screen._compositor.render_strips()[-1].text
                if text.strip():
                    return text
                await pilot.pause(0.1)
            return text

        assert "q Quit" in await footer()
        sidebar = app.query_one("#tools", Sidebar)
        for name in sidebar.page_names():
            sidebar.show_page(name)
            await pilot.pause(0.1)
            app.query_one(f"#tool-{name}").focus()
            await pilot.pause(0.2)
            assert "q Quit" in await footer(), name
        await pilot.press("2")
        await pilot.pause(0.2)
        assert "q Quit" in await footer()


class TextFieldPane(ToolPane):
    def compose(self):
        yield Input(id="field")


async def test_space_from_a_terminal_using_the_extended_keyboard_protocol_is_typed():
    tool = Tool(name="text", title="Text", description="", pane=TextFieldPane)
    app = AthenaApp(Discovery(tools=[tool]))
    keys = [
        event for event in XTermParser(False).feed("\x1b[32;1u") if isinstance(event, events.Key)
    ]
    assert keys[0].key == "space"
    assert keys[0].character is None, "Textual fixed this, so the workaround can be removed"
    async with app.run_test() as pilot:
        field = app.query_one("#field", Input)
        field.focus()
        await pilot.press("a")
        app.post_message(keys[0])
        await pilot.pause()
        await pilot.press("b")
        assert field.value == "a b"


async def test_welcome_comes_first_with_the_sidebar_focused_and_lists_tools():
    app = AthenaApp(Discovery(tools=[fake_tool("alpha")]), welcome=True)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert current_page(app) == "tool-welcome"
        assert app.focused is app.query_one("#tools")
        text = str(app.query_one("#welcome-tools", Static).content)
        assert "Alpha" in text
        await pilot.press("down")
        # Moving by key shows the page once the highlight rests.
        await rested(pilot, app, "tool-alpha")
        await pilot.press("enter")
        await pilot.press("x")
        assert app.query_one("#tool-alpha", FakePane).marked == 1


async def test_tools_without_a_page_are_not_listed_on_welcome():
    tool = Tool(name="cli", title="CLI only", description="")
    app = AthenaApp(Discovery(tools=[tool]), welcome=True)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert "CLI only" not in str(app.query_one("#welcome-tools", Static).content)


async def test_disclaimer_replaces_the_title_bar_on_every_page():
    from textual.widgets import Header

    from athena.core.disclaimer import DISCLAIMER

    app = AthenaApp()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert not app.query(Header)
        assert app.screen._compositor.render_strips()[0].text.strip() == DISCLAIMER


async def test_pages_are_only_built_when_first_shown():
    app = AthenaApp(Discovery(tools=[fake_tool("alpha"), fake_tool("beta"), fake_tool("gamma")]))
    async with app.run_test() as pilot:
        assert not app._panes["beta"][1].is_attached
        app.query_one("#tools", OptionList).focus()
        await pilot.press("down", "down")
        await rested(pilot, app, "tool-gamma")
        assert app._panes["gamma"][1].is_attached


async def test_a_suggestion_for_an_unbuilt_page_builds_it_first():
    from athena.core.suggestion import Suggestion

    app = AthenaApp(Discovery(tools=[fake_tool("alpha"), fake_tool("beta")]))
    async with app.run_test() as pilot:
        await app._send_to_tool(Suggestion("beta", "", "mark", ""))
        await pilot.pause()
        assert current_page(app) == "tool-beta" and app.focused is app.query_one("#tool-beta")
