from textual.app import App
from textual.widgets import DataTable, Input, OptionList, Static

from athena.core.browser import BrowserError
from athena.tools.osint.lookup import LookupResult
from athena.tools.osint.pane import OsintPane
from athena.tools.osint.people_tab import PeopleTab
from athena.tools.osint.profiles import CONFIRMED, UNVERIFIED, ProfileStore
from athena.tools.osint.settings import Settings
from athena.tools.osint.sites import ManualSite, SiteCatalog

CATALOG = SiteCatalog(
    [], [ManualSite("LinkedIn", "social", "https://www.linkedin.com/in/{account}")]
)


class Harness(App[None]):
    def __init__(self, pane):
        super().__init__()
        self.pane = pane

    def compose(self):
        yield self.pane

    def on_mount(self):
        self.pane.focus()


def make_app(store, *results, **options):
    async def checker(_username, _sites):
        for result in results:
            yield result

    options.setdefault("settings_loader", Settings)
    return Harness(OsintPane(store=store, loader=lambda: CATALOG, checker=checker, **options))


def status(app):
    return str(app.query_one("#people-status", Static).content)


def link_rows(app):
    table = app.query_one("#person-links", DataTable)
    return [
        (table.get_row_at(i)[0].plain, table.get_row_at(i)[1].plain) for i in range(table.row_count)
    ]


async def to_people(pilot):
    await pilot.press("2")
    await pilot.pause()


async def test_empty_state_explains_what_to_do(tmp_path):
    app = make_app(ProfileStore(tmp_path))
    async with app.run_test() as pilot:
        await to_people(pilot)
        assert "Press n" in status(app)


async def test_create_person_through_the_dialog(tmp_path):
    store = ProfileStore(tmp_path)
    app = make_app(store)
    async with app.run_test() as pilot:
        await to_people(pilot)
        await pilot.press("n", *"Jane", "enter")
        await pilot.pause()
        assert store.get("jane").name == "Jane"
        assert "Jane" in str(app.query_one("#person-details", Static).content)


async def test_cancelling_the_dialog_creates_nothing(tmp_path):
    store = ProfileStore(tmp_path)
    app = make_app(store)
    async with app.run_test() as pilot:
        await to_people(pilot)
        await pilot.press("n", *"Jane", "escape")
        await pilot.pause()
    assert store.load_all() == ([], {})


async def test_add_confirm_and_remove_a_link(tmp_path):
    store = ProfileStore(tmp_path)
    store.create("Jane")
    app = make_app(store)
    async with app.run_test() as pilot:
        await to_people(pilot)
        await pilot.press("a", *"https://a.test/x", "enter")
        await pilot.pause()
        assert link_rows(app) == [(UNVERIFIED, "https://a.test/x")]
        await pilot.press("c")
        await pilot.pause()
        assert link_rows(app) == [(CONFIRMED, "https://a.test/x")]
        assert store.get("jane").links[0].status == CONFIRMED
        await pilot.press("c")
        await pilot.pause()
        assert link_rows(app) == [(UNVERIFIED, "https://a.test/x")]
        await pilot.press("r")
        await pilot.pause()
        assert link_rows(app) == []


async def test_bad_link_is_explained(tmp_path):
    store = ProfileStore(tmp_path)
    store.create("Jane")
    app = make_app(store)
    async with app.run_test() as pilot:
        await to_people(pilot)
        await pilot.press("a", *"javascript:x", "enter")
        await pilot.pause()
        assert "http" in status(app)
        assert link_rows(app) == []


async def test_open_link_only_on_keypress(tmp_path):
    store = ProfileStore(tmp_path)
    store.add_link(store.create("Jane").slug, "https://a.test/x")
    opened = []
    app = make_app(store, opener=opened.append)
    async with app.run_test() as pilot:
        await to_people(pilot)
        assert opened == []
        await pilot.press("o")
    assert opened == ["https://a.test/x"]


async def test_browser_failure_is_shown(tmp_path):
    store = ProfileStore(tmp_path)
    store.add_link(store.create("Jane").slug, "https://a.test/x")

    def fail(_url):
        raise BrowserError("no browser")

    app = make_app(store, opener=fail)
    async with app.run_test() as pilot:
        await to_people(pilot)
        await pilot.press("o")
        assert "no browser" in status(app)


async def test_search_filters_across_fields_as_you_type(tmp_path):
    store = ProfileStore(tmp_path)
    store.create("Jane", clues=["works at microsoft"])
    store.create("Bob")
    app = make_app(store)
    async with app.run_test() as pilot:
        await to_people(pilot)
        people = app.query_one("#people-list", OptionList)
        assert people.option_count == 2
        await pilot.press("slash", *"micro")
        await pilot.pause()
        assert people.option_count == 1
        assert people.get_option_at_index(0).id == "jane"
        await pilot.press("enter", "escape")


async def test_hand_edit_shows_up_and_broken_edit_is_reported(tmp_path):
    store = ProfileStore(tmp_path)
    path = store.path_for(store.create("Jane").slug)

    def editor(target):
        assert target == str(path)
        path.write_text("---\nname: Jane Renamed\n---\nnotes\n")

    app = make_app(store)
    async with app.run_test() as pilot:
        await to_people(pilot)
        tab = app.query_one("#people-tab", PeopleTab)
        tab._editor = editor
        await pilot.press("e")
        await pilot.pause()
        assert "Jane Renamed" in str(app.query_one("#person-details", Static).content)

        tab._editor = lambda _target: path.write_text("broken")
        await pilot.press("e")
        await pilot.pause()
        assert "left untouched" in status(app)
        assert path.read_text() == "broken"


async def test_delete_needs_an_explicit_yes(tmp_path):
    store = ProfileStore(tmp_path)
    store.create("Jane")
    app = make_app(store)
    async with app.run_test() as pilot:
        await to_people(pilot)
        await pilot.press("d", "n")
        await pilot.pause()
        assert store.get("jane")
        await pilot.press("d", "y")
        await pilot.pause()
    assert store.load_all() == ([], {})


async def test_look_up_fills_the_search_but_does_not_start_it(tmp_path):
    store = ProfileStore(tmp_path)
    store.create("Jane", ["janed"], ["works at microsoft"])
    started = []

    async def checker(username, _sites):
        started.append(username)
        return
        yield

    app = Harness(
        OsintPane(store=store, loader=lambda: CATALOG, checker=checker, settings_loader=Settings)
    )
    async with app.run_test() as pilot:
        await to_people(pilot)
        await pilot.press("l")
        await pilot.pause()
        assert app.query_one("#username", Input).value == "janed"
        assert app.query_one("#clues", Input).value == "works at microsoft"
        assert started == []
        await pilot.press("enter")
        await app.workers.wait_for_complete()
    assert started == ["janed"]


async def test_look_up_without_a_username_uses_the_name(tmp_path):
    store = ProfileStore(tmp_path)
    store.create("Jane Doe")
    app = make_app(store)
    async with app.run_test() as pilot:
        await to_people(pilot)
        await pilot.press("l")
        await pilot.pause()
        assert app.query_one("#username", Input).value == "Jane Doe"


async def test_web_search_opens_name_username_and_clue_searches(tmp_path):
    store = ProfileStore(tmp_path)
    store.create("Jane Doe", ["janed"], ["has a binance account"])
    opened = []
    app = make_app(store, many_opener=opened.extend)
    async with app.run_test() as pilot:
        await to_people(pilot)
        assert opened == []
        await pilot.press("w")
        await app.workers.wait_for_complete()
    assert len(opened) == 4
    assert all(url.startswith("https://duckduckgo.com/?q=") for url in opened)


async def test_found_account_can_be_added_to_a_profile_as_unverified(tmp_path):
    store = ProfileStore(tmp_path)
    found = LookupResult("GitHub", "coding", "https://github.com/janed", "found")
    app = make_app(store, found)
    async with app.run_test() as pilot:
        await pilot.press("u", *"janed", "tab", *"works at microsoft", "enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        table = app.query_one("#results", DataTable)
        assert table.get_row_at(0)[1].plain == "GitHub"
        table.focus()
        await pilot.press("home")
        await pilot.press("a", *"Jane", "enter")
        await pilot.pause()
    profile = store.get("jane")
    assert profile.links[0].url == "https://github.com/janed"
    assert profile.links[0].status == UNVERIFIED
    assert profile.usernames == ["janed"]
    assert profile.clues == ["works at microsoft"]


async def test_adding_to_an_existing_name_reuses_the_profile(tmp_path):
    store = ProfileStore(tmp_path)
    store.create("Jane Doe")
    found = LookupResult("GitHub", "coding", "https://github.com/janed", "found")
    app = make_app(store, found)
    async with app.run_test() as pilot:
        await pilot.press("u", *"janed", "enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.press("a", *"jane doe", "enter")
        await pilot.pause()
    assert [p.slug for p in store.load_all()[0]] == ["jane-doe"]
    assert len(store.get("jane-doe").links) == 1


async def test_major_socials_key_and_button_open_tabs(tmp_path):
    opened = []
    app = make_app(ProfileStore(tmp_path), many_opener=opened.append)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("u", *"janed", "escape", "m")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "https://www.linkedin.com/in/janed" in opened[0]
        assert "Opened 7 major social tabs" in str(app.query_one("#lookup-status", Static).content)
        await pilot.click("#major")
        await app.workers.wait_for_complete()
        await pilot.pause()
    assert len(opened) == 2


async def test_major_socials_needs_a_username_first(tmp_path):
    opened = []
    app = make_app(ProfileStore(tmp_path), many_opener=opened.append)
    async with app.run_test() as pilot:
        await pilot.press("m")
        await pilot.pause()
        assert "Enter a username or real name" in str(
            app.query_one("#lookup-status", Static).content
        )
    assert opened == []


async def test_clues_add_searches_and_star_matching_sites(tmp_path):
    found = LookupResult("Binance", "finance", "https://binance.test/janed", "found")
    other = LookupResult("Other", "coding", "https://other.test/janed", "found")
    catalog = SiteCatalog(
        [], [ManualSite("LinkedIn", "social", "https://www.linkedin.com/in/{account}")]
    )
    opened = []

    async def checker(_username, _sites):
        yield other
        yield found

    def loader():
        from athena.tools.osint.sites import Site

        site = Site(
            "Binance",
            "finance",
            "https://b.test/{account}",
            "https://b.test/{account}",
            200,
            "a",
            404,
            "b",
        )
        return SiteCatalog([site], catalog.manual)

    app = Harness(
        OsintPane(
            store=ProfileStore(tmp_path),
            loader=loader,
            checker=checker,
            settings_loader=Settings,
            many_opener=opened.append,
        )
    )
    async with app.run_test() as pilot:
        await pilot.press("u", *"janed", "tab", *"has a binance account", "enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        table = app.query_one("#results", DataTable)
        rows = [table.get_row_at(i) for i in range(table.row_count)]
        assert rows[0][0].plain == "exists ★"
        assert rows[0][1].plain == "Binance"
        assert rows[1][1].plain == "Other"
        assert rows[2][0].plain == "web search"
        await pilot.press("s")
        await app.workers.wait_for_complete()
    assert len(opened[0]) == 2
    assert not any("linkedin" in url for url in opened[0])


async def test_web_searches_key_explains_when_there_are_none(tmp_path):
    app = make_app(ProfileStore(tmp_path))
    async with app.run_test() as pilot:
        await pilot.press("s")
        assert "Add clues" in str(app.query_one("#lookup-status", Static).content)
