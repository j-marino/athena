from textual.app import App
from textual.widgets import Label

from athena.tui.pane import ToolPane
from athena.tui.widgets import Option, OptionSeparator, OptionsPanel, Toggle


def rendered_rows(app):
    return [strip.text for strip in app.screen._compositor.render_strips()]


class Page(ToolPane):
    def __init__(self, count):
        super().__init__()
        self.count = count

    def compose(self):
        with OptionsPanel():
            for number in range(self.count):
                yield Toggle(f"opt{number}", id=f"opt{number}")


class Host(App[None]):
    def __init__(self, count):
        super().__init__()
        self.count = count

    def compose(self):
        yield Page(self.count)


def separators_in_option_row(app):
    row = next(row for row in rendered_rows(app) if "opt0" in row)
    return row.strip().strip("│").count("│")


async def test_separator_is_centred_between_options():
    class Mixed(ToolPane):
        def compose(self):
            with OptionsPanel():
                yield Toggle("alpha")
                with Option():
                    yield Label("beta")
                yield Toggle("gamma")

    class MixedHost(App[None]):
        def compose(self):
            yield Mixed()

    app = MixedHost()
    async with app.run_test(size=(120, 10)) as pilot:
        await pilot.pause()
        row = next(row for row in rendered_rows(app) if "alpha" in row)
        assert "alpha  │  beta  │  ▐ ▌ gamma" in row


async def test_separator_appears_between_each_option_automatically():
    for count, expected in ((1, 0), (2, 1), (5, 4)):
        app = Host(count)
        async with app.run_test(size=(120, 10)) as pilot:
            await pilot.pause()
            assert separators_in_option_row(app) == expected


async def test_plain_widgets_are_wrapped_and_groups_stay_one_option():
    class Grouped(ToolPane):
        def compose(self):
            with OptionsPanel(id="panel"):
                yield Toggle("one")
                with Option():
                    yield Label("two")
                    yield Label("three")

    class GroupedHost(App[None]):
        def compose(self):
            yield Grouped()

    app = GroupedHost()
    async with app.run_test(size=(120, 10)) as pilot:
        await pilot.pause()
        panel = app.query_one("#panel")
        assert len(panel.query(Option)) == 2
        assert len(panel.query(OptionSeparator)) == 1
