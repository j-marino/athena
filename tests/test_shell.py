from textual.widgets import ContentSwitcher, OptionList, Static

from athena.core.registry import Discovery
from athena.core.tool import Tool
from athena.tui.app import AthenaApp
from athena.tui.pane import ToolPane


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
        assert current_page(app) == "tool-beta"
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
        assert current_page(app) == "tool-screen"
        await pilot.press("o")
        assert app.query_one("#ocr-switch").value is True
