import pytest
from textual.widgets import DataTable, Static
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import Discovery
from athena.core.registry import discover as discover_tools
from athena.tools.web import TOOL, scope
from athena.tools.web.discover import DiscoverError, discover, folder_of
from athena.tools.web.inspect import inspect_url
from athena.tools.web.suggest import suggest
from athena.tui.app import AthenaApp

from .conftest import Handler


@pytest.fixture
def words(tmp_path):
    file = tmp_path / "words.txt"
    file.write_text("# comment\nadmin\nsecret-admin\nnothing-here\nold\nabout\n")
    return str(file)


def titles(findings):
    return {finding.title for finding in findings}


def test_nothing_is_sent_to_a_host_outside_the_scope(site):
    with pytest.raises(Exception, match="isn't in your scope"):
        list(inspect_url(site))
    assert Handler.requests == []


def test_inspect_finds_the_usual_web_clues(site):
    scope.add(site)
    found = list(inspect_url(site))
    names = titles(found)
    assert "flag{in_a_header}" in names
    assert "The server says it runs Werkzeug/2.0.1 Python/3.9" in names
    assert any(t.startswith("HTML comment: TODO: remove /secret-admin") for t in names)
    assert "Hidden form field role" in names and "Login form" in names
    assert "Made with TinyShop 1.2" in names
    assert "robots.txt lists 1 paths" in names
    assert "The site exposes its .git folder" in names
    assert "The script mentions 1 interesting paths" in names
    assert "Possible apiKey in a script" in names and "The script has a source map" in names
    cookie = next(f for f in found if f.title == "Cookie session")
    assert "It's a JWT" in cookie.detail and "the signature isn't checked" in cookie.detail
    assert all(finding.detail for finding in found)


def test_discover_skips_the_servers_fake_not_found_pages(site, words):
    scope.add(site)
    found = list(discover(site, words, rate=200))
    names = titles(found)
    assert {"/admin (403)", "/secret-admin (200)", "/old (301)", "/about (200)"} <= names
    assert "/nothing-here (200)" not in names  # Same as the fake not-found page.
    assert "flag{found_by_discovery}" in names


def test_discover_never_follows_redirects_out_of_scope(site, words):
    scope.add(site)
    list(discover(site, words, rate=200))
    assert all("elsewhere" not in path for path in Handler.requests)


def test_discover_needs_a_wordlist(site):
    scope.add(site)
    with pytest.raises(DiscoverError, match="no web-content wordlist"):
        list(discover(site))


def test_the_search_folder_comes_from_the_address():
    assert folder_of("http://x/app/login.php?a=1") == "http://x/app/"
    assert folder_of("http://x:8080") == "http://x:8080/"


def test_scope_hosts_are_normalised():
    assert scope.add("HTTP://Chal.CTF:8080/path") == "chal.ctf"
    assert scope.in_scope("https://chal.ctf/other") and not scope.in_scope("http://evil.ctf/")
    with pytest.raises(scope.ScopeError):
        scope.add("not a host!")


def test_a_copied_address_is_offered_to_the_web_tool():
    [offer] = suggest("http://challenge.ctf:8080/login")
    assert offer.tool == "web" and offer.action == "inspect"
    assert suggest("just some text") == []


def test_the_cli_refuses_hosts_outside_the_scope(site):
    runner = CliRunner()
    app = build_app(discover_tools())
    result = runner.invoke(app, ["web", "inspect", site])
    assert result.exit_code == 1 and "isn't in your scope" in result.output
    assert Handler.requests == []
    runner.invoke(app, ["web", "scope", "add", site])
    result = runner.invoke(app, ["web", "inspect", site])
    assert result.exit_code == 0 and "flag{in_a_header}" in result.output


async def test_the_page_asks_before_adding_a_host_then_inspects(site):
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("u", *site, "enter")
        await pilot.pause()
        assert Handler.requests == []  # Nothing until you say yes.
        await pilot.press("y")
        await app.workers.wait_for_complete()
        await pilot.pause(0.3)
        table = app.query_one("#web-findings", DataTable)
        names = [table.get_row_at(i)[2].plain for i in range(table.row_count)]
        assert "flag{in_a_header}" in names
        assert table.get_row_at(0)[0].plain == "flag?"  # Flags first.
        assert "Done" in str(app.query_one("#web-status", Static).content)
    assert scope.in_scope(site)


async def test_saying_no_sends_nothing(site):
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("u", *site, "enter")
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
    assert Handler.requests == [] and not scope.in_scope(site)
