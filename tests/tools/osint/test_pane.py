import asyncio
from pathlib import Path
from tempfile import mkdtemp

from rich.text import Text
from textual.app import App
from textual.widgets import DataTable, Input, Static

from athena.core.browser import BrowserError
from athena.tools.osint.lookup import LookupResult
from athena.tools.osint.pane import OsintPane
from athena.tools.osint.profiles import ProfileStore
from athena.tools.osint.settings import Settings
from athena.tools.osint.sites import ManualSite, Site, SiteCatalog, SitesError

CATALOG = SiteCatalog(
    checkable=[],
    manual=[ManualSite("LinkedIn", "social", "https://www.linkedin.com/in/{account}")],
)
FOUND = LookupResult("[bold]GitHub[/bold]", "coding", "https://github.com/jane", "found")
MISSING = LookupResult("Gone", "coding", "https://gone.test/jane", "not_found")
UNCLEAR = LookupResult("Blocked", "gaming", "https://blocked.test/jane", "unknown")


class Harness(App[None]):
    def __init__(self, pane):
        super().__init__()
        self.pane = pane

    def compose(self):
        yield self.pane

    def on_mount(self):
        self.pane.focus()


def checker_for(*results):
    async def checker(_username, _sites):
        for result in results:
            yield result

    return checker


def make_pane(store=None, **options):
    options.setdefault("loader", lambda: CATALOG)
    options.setdefault("settings_loader", Settings)
    return OsintPane(store=store or ProfileStore(Path(mkdtemp())), **options)


def make_app(*results, opener=lambda _url: None, loader=lambda: CATALOG, **options):
    return Harness(
        make_pane(loader=loader, checker=checker_for(*results), opener=opener, **options)
    )


def status(app):
    return str(app.query_one("#lookup-status", Static).content)


def sites_shown(app):
    table = app.query_one("#results", DataTable)
    return [table.get_row_at(i)[1].plain for i in range(table.row_count)]


async def search(app, pilot, username="jane"):
    await pilot.press("u", *username, "enter")
    await app.workers.wait_for_complete()
    await pilot.pause()


async def test_manual_links_are_listed_without_needing_a_check():
    app = make_app()
    async with app.run_test() as pilot:
        await search(app, pilot)
        assert sites_shown(app) == ["LinkedIn"]
        assert "Done" in status(app)


async def test_shows_found_and_hides_not_found():
    app = make_app(FOUND, MISSING)
    async with app.run_test() as pilot:
        await search(app, pilot)
        assert sites_shown(app) == ["[bold]GitHub[/bold]", "LinkedIn"]
        assert "found 1, not found 1, unclear 0" in status(app)


async def test_site_names_are_never_treated_as_markup():
    app = make_app(FOUND)
    async with app.run_test() as pilot:
        await search(app, pilot)
        cell = app.query_one("#results", DataTable).get_row_at(0)[1]
        assert isinstance(cell, Text)
        assert cell.plain == "[bold]GitHub[/bold]"


async def test_unclear_results_can_be_shown_and_hidden():
    app = make_app(UNCLEAR)
    async with app.run_test() as pilot:
        await search(app, pilot)
        assert sites_shown(app) == ["LinkedIn"]
        app.pane.focus()
        await pilot.press("v")
        await pilot.pause()
        assert sites_shown(app) == ["LinkedIn", "Blocked"]
        await pilot.press("v")
        await pilot.pause()
        assert sites_shown(app) == ["LinkedIn"]


async def test_open_link_uses_the_selected_row_even_when_some_are_hidden():
    opened = []
    app = make_app(UNCLEAR, FOUND, opener=opened.append)
    async with app.run_test() as pilot:
        await search(app, pilot)
        app.pane.focus()
        await pilot.press("v")
        await pilot.pause()
        assert sites_shown(app) == ["[bold]GitHub[/bold]", "LinkedIn", "Blocked"]
        app.query_one("#results", DataTable).focus()
        await pilot.press("down", "down", "o")
        assert opened == ["https://blocked.test/jane"]


async def test_nothing_is_opened_without_a_keypress():
    opened = []
    app = make_app(FOUND, opener=opened.append)
    async with app.run_test() as pilot:
        await search(app, pilot)
    assert opened == []


async def test_open_with_no_results():
    opened = []
    app = make_app(opener=opened.append)
    async with app.run_test() as pilot:
        await pilot.press("o")
        assert "no link" in status(app)
    assert opened == []


async def test_browser_failure_is_shown():
    def fail(_url):
        raise BrowserError("no browser")

    app = make_app(opener=fail)
    async with app.run_test() as pilot:
        await search(app, pilot)
        await pilot.press("o")
        assert "no browser" in status(app)


async def test_no_lookup_until_a_username_is_submitted():
    loads = []

    def loader():
        loads.append(True)
        return CATALOG

    app = make_app(loader=loader)
    async with app.run_test() as pilot:
        await pilot.press("u", "j", "a")
        await pilot.pause()
    assert loads == []


async def test_unusable_username_is_explained():
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press("u", "enter")
        await pilot.pause()
        assert "Enter a username or real name" in status(app)
        assert not app.query_one("#usernames-tab")._lookup_active


async def test_invalid_username_is_explained_without_a_lookup():
    loads = []

    def loader():
        loads.append(True)
        return CATALOG

    app = make_app(loader=loader)
    async with app.run_test() as pilot:
        await pilot.press("u", "a", "/", "b", "enter")
        await pilot.pause()
        assert "Usernames can only use" in status(app)
    assert loads == []


async def test_invalid_name_is_explained_without_a_lookup():
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press("u", "a", "space", "<", "b", "enter")
        await pilot.pause()
        assert "Names can only use" in status(app)


async def test_site_list_failure_is_shown_and_pane_recovers():
    def fail():
        raise SitesError("offline")

    app = make_app(loader=fail)
    async with app.run_test() as pilot:
        await search(app, pilot)
        assert "offline" in status(app)
        assert not app.query_one("#usernames-tab")._lookup_active


async def test_stop_cancels_a_running_lookup():
    started = asyncio.Event()

    async def endless(_username, _sites):
        yield FOUND
        started.set()
        await asyncio.sleep(60)

    app = Harness(make_pane(checker=endless))
    async with app.run_test() as pilot:
        await pilot.press("u", "j", "enter")
        await asyncio.wait_for(started.wait(), 5)
        app.pane.focus()
        await pilot.press("x")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "Stopped" in status(app)
        assert not app.query_one("#usernames-tab")._lookup_active
        assert "[bold]GitHub[/bold]" in sites_shown(app)


async def test_second_lookup_replaces_the_first():
    app = make_app(FOUND)
    async with app.run_test() as pilot:
        await search(app, pilot)
        await search(app, pilot, "bob")
        assert sites_shown(app).count("[bold]GitHub[/bold]") == 1


async def test_finds_arrive_above_manual_links_without_moving_the_cursor():
    second = LookupResult("Second", "coding", "https://second.test/jane", "found")
    release = asyncio.Event()

    async def checker(_username, _sites):
        yield FOUND
        await release.wait()
        yield second

    app = Harness(make_pane(checker=checker))
    async with app.run_test() as pilot:
        await pilot.press("u", "j", "enter")
        await pilot.pause(0.05)
        table = app.query_one("#results", DataTable)
        table.focus()
        await pilot.press("down")
        assert table.get_row_at(table.cursor_row)[1].plain == "LinkedIn"
        release.set()
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert sites_shown(app) == ["[bold]GitHub[/bold]", "Second", "LinkedIn"]
        assert table.get_row_at(table.cursor_row)[1].plain == "LinkedIn"


async def test_untouched_cursor_stays_on_the_top_row():
    app = make_app(FOUND)
    async with app.run_test() as pilot:
        await search(app, pilot)
        table = app.query_one("#results", DataTable)
        assert table.cursor_row == 0
        assert table.get_row_at(0)[1].plain == "[bold]GitHub[/bold]"


def rows(app):
    table = app.query_one("#results", DataTable)
    return [
        (table.get_row_at(i)[0].plain, table.get_row_at(i)[1].plain) for i in range(table.row_count)
    ]


async def test_real_name_builds_searches_and_contacts_no_sites():
    checks = []

    async def checker(username, _sites):
        checks.append(username)
        return
        yield

    loads = []

    def loader():
        loads.append(True)
        return CATALOG

    app = Harness(make_pane(checker=checker, loader=loader))
    async with app.run_test() as pilot:
        await pilot.press("u", *"Jane", "space", *"Doe", "enter")
        await pilot.pause()
        shown = rows(app)
        assert ("try username", "janedoe") in shown
        assert ("try username", "jdoe") in shown
        assert ("web search", '"Jane Doe"') in shown
        assert ("check yourself", "LinkedIn") in shown
        assert "No sites were contacted" in status(app)
    assert checks == []
    assert loads == []


async def test_enter_on_a_possible_username_checks_only_that_one():
    checks = []

    async def checker(username, _sites):
        checks.append(username)
        yield LookupResult("GitHub", "coding", f"https://github.com/{username}", "found")

    app = Harness(make_pane(checker=checker))
    async with app.run_test() as pilot:
        await pilot.press("u", *"Jane", "space", *"Doe", "enter")
        await pilot.pause()
        assert rows(app)[0] == ("try username", "janedoe")
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert app.query_one("#username", Input).value == "janedoe"
        assert rows(app)[0] == ("exists", "GitHub")
        assert ("web search", '"Jane Doe"') in rows(app)
    assert checks == ["janedoe"]


async def test_enter_on_other_rows_does_nothing():
    checks = []

    async def checker(username, _sites):
        checks.append(username)
        return
        yield

    app = Harness(make_pane(checker=checker))
    async with app.run_test() as pilot:
        await pilot.press("u", *"Jane", "space", *"Doe", "enter")
        await pilot.pause()
        table = app.query_one("#results", DataTable)
        web = next(i for i, row in enumerate(rows(app)) if row[0] == "web search")
        table.move_cursor(row=web)
        await pilot.press("enter")
        await pilot.pause()
    assert checks == []


async def test_clues_shape_the_name_searches():
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press(
            "c", *"works at microsoft", "escape", "u", *"Jane", "space", *"Doe", "enter"
        )
        await pilot.pause()
        assert ("web search", '"Jane Doe" "microsoft"') in rows(app)


async def test_major_socials_for_a_name_use_people_searches():
    opened = []
    app = make_app(many_opener=opened.append)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("u", *"Jane", "space", *"Doe", "escape", "m")
        await app.workers.wait_for_complete()
    assert "https://www.linkedin.com/search/results/people/?keywords=Jane%20Doe" in opened[0]
    assert any("site%3Ainstagram.com" in url for url in opened[0])


async def test_only_accounts_can_be_added_to_a_profile():
    store = ProfileStore(Path(mkdtemp()))
    app = Harness(make_pane(store=store, checker=checker_for()))
    async with app.run_test() as pilot:
        await pilot.press("u", *"Jane", "space", *"Doe", "enter")
        await pilot.pause()
        await pilot.press("a")
        await pilot.pause()
        assert "Only accounts" in status(app)
    assert store.load_all() == ([], {})


async def test_adding_after_checking_a_variant_suggests_the_person_and_keeps_the_username():
    store = ProfileStore(Path(mkdtemp()))
    found = LookupResult("GitHub", "coding", "https://github.com/janedoe", "found")
    app = Harness(make_pane(store=store, checker=checker_for(found)))
    async with app.run_test() as pilot:
        await pilot.press("u", *"Jane", "space", *"Doe", "enter")
        await pilot.pause()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.press("a")
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
    profile = store.get("jane-doe")
    assert profile.usernames == ["janedoe"]
    assert profile.links[0].url == "https://github.com/janedoe"


async def test_likely_finds_are_labelled_and_sorted_below_confirmed_ones():
    likely = LookupResult("Loose", "sherlock", "https://l.test/j", "found", source="sherlock")
    sure = LookupResult("Sure", "coding", "https://s.test/j", "found")
    app = make_app(likely, sure)
    async with app.run_test() as pilot:
        await search(app, pilot)
        assert rows(app)[:2] == [("exists", "Sure"), ("likely", "Loose")]


async def test_sherlock_can_be_turned_off():
    seen = []
    catalog = SiteCatalog(
        [
            Site(
                "Strict",
                "coding",
                "https://a.test/{account}",
                "https://a.test/{account}",
                200,
                "a",
                404,
                "b",
            ),
            Site(
                "Loose",
                "sherlock",
                "https://b.test/{account}",
                "https://b.test/{account}",
                0,
                "",
                0,
                "",
                source="sherlock",
                rule="status",
            ),
        ],
        [],
    )

    async def checker(_username, sites):
        seen.append([site.name for site in sites])
        return
        yield

    app = Harness(make_pane(loader=lambda: catalog, checker=checker))
    async with app.run_test() as pilot:
        await search(app, pilot)
        app.pane.focus()
        await pilot.press("h")
        await pilot.pause()
        await search(app, pilot)
    assert seen == [["Strict", "Loose"], ["Strict"]]


async def test_missing_sherlock_list_is_mentioned_after_the_lookup():
    catalog = SiteCatalog([], [], warning="Checked without Sherlock\u2019s sites: offline")
    app = make_app(loader=lambda: catalog)
    async with app.run_test() as pilot:
        await search(app, pilot)
        assert "without Sherlock" in status(app)


async def test_all_options_fit_at_a_normal_width():
    app = make_app()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause(0.1)
        text = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
        for label in ("Unclear", "Sherlock", "Major socials", "Web searches"):
            assert label in text
