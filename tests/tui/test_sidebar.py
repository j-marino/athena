from textual.widgets import ContentSwitcher, Static

from athena.core import settings
from athena.core.registry import Discovery
from athena.core.tool import Tool
from athena.tui.app import FOLDED_SETTING, SETTLE_SECONDS, AthenaApp
from athena.tui.pane import ToolPane
from athena.tui.sidebar import Owner, Page, Sidebar, arrange, installed_owners

CTF = Owner("ctf", "CTF", tools=("ctf", "steg", "decode"), sections=("ctf", "steg"))
GAMES = Owner("games", "Games", tools=("games",))


class FakePane(ToolPane):
    def __init__(self, label):
        super().__init__()
        self.label = label

    def compose(self):
        yield Static(self.label)


def fake_tool(name, title=None):
    return Tool(name=name, title=title or name.title(), description="", pane=lambda: FakePane(name))


def tools(*names):
    return Discovery(tools=[fake_tool(name) for name in names])


def current_page(app):
    return app.query_one("#pages", ContentSwitcher).current


def shown(app):
    sidebar = app.query_one("#tools", Sidebar)
    return [str(sidebar.get_option_at_index(i).prompt) for i in range(sidebar.option_count)]


def test_pages_group_by_the_part_that_owns_them_in_its_own_order():
    pages = [Page(name, name.title()) for name in ("ask", "decode", "ctf", "games", "steg")]
    groups = arrange(pages, [CTF, GAMES])
    assert [(group.name, [page.name for page in group.pages]) for group in groups] == [
        ("", ["ask"]),
        ("ctf", ["ctf", "steg", "decode"]),
        # A part with one page gets no heading.
        ("", ["games"]),
    ]


def test_recipe_folders_go_to_their_part_or_under_your_recipes():
    pages = [Page("forensics", "Forensics"), Page("osint", "Osint"), Page("ctf", "Ctf")]
    groups = arrange(pages, [CTF], sections={"forensics", "osint", "ctf"})
    assert [(group.name, [page.name for page in group.pages]) for group in groups] == [
        ("", ["ctf"]),
        ("your-recipes", ["forensics", "osint"]),
    ]


def test_with_no_parts_every_page_is_shown_on_its_own():
    groups = arrange([Page("ask", "Ask"), Page("x", "X")], [])
    assert [group.name for group in groups] == [""]


def test_installed_parts_follow_the_catalogue_order():
    names = [owner.name for owner in installed_owners()]
    assert names[:2] == ["ctf", "osint"]
    assert next(owner for owner in installed_owners() if owner.name == "ctf").sections


async def test_headings_fold_and_unfold_with_enter_and_the_arrow_keys():
    app = AthenaApp(tools("ask", "ctf", "steg", "games"), owners=[CTF, GAMES])
    async with app.run_test() as pilot:
        assert shown(app) == ["Ask", "▾ CTF", "  Ctf", "  Steg", "Games"]
        assert current_page(app) == "tool-ask"
        app.query_one("#tools").focus()
        await pilot.press("down")
        # A heading isn't a page, so the page shown doesn't change.
        assert current_page(app) == "tool-ask"
        await pilot.press("enter")
        assert shown(app) == ["Ask", "▸ CTF (2)", "Games"]
        await pilot.press("down")
        # Moving by key shows the page once the highlight rests.
        await pilot.pause(SETTLE_SECONDS + 0.1)
        assert current_page(app) == "tool-games"
        await pilot.press("up", "right")
        assert shown(app)[1] == "▾ CTF"
        await pilot.press("down", "down")
        await pilot.pause(SETTLE_SECONDS + 0.1)
        assert current_page(app) == "tool-steg"
        # Left from inside a group folds it and moves to its heading.
        await pilot.press("left")
        assert shown(app)[1] == "▸ CTF (2)"
        assert app.query_one("#tools", Sidebar).highlighted == 1


async def test_folded_groups_are_remembered_and_unfold_for_a_suggestion():
    from athena.core.suggestion import Suggestion

    settings.set_value(FOLDED_SETTING, ["ctf", "not-a-group", 7])
    app = AthenaApp(tools("ask", "ctf", "steg"), owners=[CTF])
    async with app.run_test() as pilot:
        assert shown(app) == ["Ask", "▸ CTF (2)"]
        await app._send_to_tool(Suggestion("steg", "", "", ""))
        await pilot.pause()
        assert current_page(app) == "tool-steg"
        assert shown(app) == ["Ask", "▾ CTF", "  Ctf", "  Steg"]
    assert settings.get(FOLDED_SETTING) == []


async def test_opens_on_the_first_page_showing_when_groups_are_folded():
    settings.set_value(FOLDED_SETTING, ["ctf"])
    app = AthenaApp(tools("ctf", "steg", "games"), owners=[CTF, GAMES])
    async with app.run_test():
        assert current_page(app) == "tool-games"


async def test_titles_are_never_read_as_markup():
    discovery = Discovery(tools=[fake_tool("ctf", "[b]bold[/b]"), fake_tool("steg")])
    app = AthenaApp(discovery, owners=[CTF])
    async with app.run_test():
        assert shown(app)[1] == "  [b]bold[/b]"


async def test_quit_stays_in_the_footer_with_the_real_sidebar_at_80_columns():
    app = AthenaApp()
    async with app.run_test(size=(80, 30)) as pilot:
        await pilot.pause(0.2)
        assert "q Quit" in app.screen._compositor.render_strips()[-1].text


async def test_every_real_title_fits_the_sidebar_on_one_line():
    # A title too wide wraps onto a second row, which reads like two pages.
    app = AthenaApp(welcome=True)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        sidebar = app.query_one("#tools", Sidebar)
        width = sidebar.scrollable_content_region.width
        rows = [str(sidebar.get_option_at_index(i).prompt) for i in range(sidebar.option_count)]
        assert len(rows) > 3
        assert [row for row in rows if len(row) > width] == []


def test_real_titles_are_unique_and_differ_from_their_group():
    from athena.core.registry import discover

    titles = [tool.title for tool in discover().tools if tool.pane is not None]
    assert len(titles) == len(set(titles))
    # A page named like its own group, such as OSINT under OSINT, says nothing about the page.
    group_titles = {owner.title for owner in installed_owners()}
    assert not group_titles & set(titles)


def test_parts_that_share_a_heading_are_listed_under_it():
    from athena.tui.sidebar import merged

    systems = Owner("systems", "Systems", tools=("systems",))
    owners = merged([CTF, GAMES, systems], {"dev-games": ("Dev games", ("games", "systems"))})
    assert [owner.name for owner in owners] == ["ctf", "dev-games"]
    assert owners[1].title == "Dev games"
    assert owners[1].tools == ("games", "systems")
    pages = [Page("ctf", "Ctf"), Page("games", "Practice games"), Page("systems", "Rust practice")]
    groups = arrange(pages, owners)
    assert [(group.title, [page.name for page in group.pages]) for group in groups][-1] == (
        "Dev games",
        ["games", "systems"],
    )


def test_the_installed_games_and_rust_practice_share_the_dev_games_heading():
    owners = {owner.name: owner for owner in installed_owners()}
    assert "games" not in owners and "systems" not in owners
    assert owners["dev-games"].title == "Dev games"
    assert owners["dev-games"].tools == ("games", "systems")
