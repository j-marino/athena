import json

import httpx
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.tools.osint import cli
from athena.tools.osint import lookup as lookup_module
from athena.tools.osint.profiles import ProfileStore
from athena.tools.osint.settings import Settings
from athena.tools.osint.sites import Site, SiteCatalog, parse_catalog

runner = CliRunner()


def entry(name, cat, uri):
    return {
        "name": name,
        "cat": cat,
        "uri_check": uri,
        "e_code": 200,
        "e_string": "profile",
        "m_code": 404,
        "m_string": "missing",
    }


CATALOG = parse_catalog(
    {
        "sites": [
            entry("Exists", "coding", "https://exists.test/{account}"),
            entry("Missing", "coding", "https://missing.test/{account}"),
            entry("Blocked", "gaming", "https://blocked.test/{account}"),
            entry("Instagram", "social", "https://www.instagram.com/{account}/"),
            entry("Adult", "xx NSFW xx", "https://adult.test/{account}"),
        ]
    }
)


def install(monkeypatch):
    requested = []

    def handler(request):
        requested.append(request.url.host)
        if request.url.host == "exists.test":
            return httpx.Response(200, text="profile")
        if request.url.host == "missing.test":
            return httpx.Response(404, text="missing")
        return httpx.Response(403, text="blocked")

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        lookup_module.httpx,
        "AsyncClient",
        lambda **kwargs: real_client(**{**kwargs, "transport": httpx.MockTransport(handler)}),
    )
    monkeypatch.setattr(cli, "load_sites", lambda: CATALOG)
    monkeypatch.setattr(cli, "load_settings", Settings)
    return requested


def test_text_report(monkeypatch):
    install(monkeypatch)
    result = runner.invoke(cli.app, ["username", "jane"])
    assert result.exit_code == 0
    assert "Exists" in result.stdout
    assert "isn't necessarily the same person" in result.stdout
    assert "https://www.linkedin.com/in/jane" in result.stdout
    assert "Found 1, not found 1, unclear 1." in result.stdout
    assert result.stdout.index("linkedin.com") < result.stdout.index("Accounts named")


def test_json_report(monkeypatch):
    install(monkeypatch)
    report = json.loads(runner.invoke(cli.app, ["username", "jane", "--json"]).stdout)
    statuses = {r["site"]: r["status"] for r in report["results"]}
    assert statuses == {"Exists": "found", "Missing": "not_found", "Blocked": "unknown"}
    assert any(m["site"] == "Instagram" for m in report["manual"])


def test_strict_and_sensitive_sites_are_never_requested(monkeypatch):
    requested = install(monkeypatch)
    runner.invoke(cli.app, ["username", "jane"])
    assert sorted(requested) == ["blocked.test", "exists.test", "missing.test"]


def test_category_limits_requests(monkeypatch):
    requested = install(monkeypatch)
    runner.invoke(cli.app, ["username", "jane", "--category", "gaming"])
    assert requested == ["blocked.test"]


def test_invalid_username_fails_before_any_request(monkeypatch):
    requested = install(monkeypatch)
    result = runner.invoke(cli.app, ["username", "a/b"])
    assert result.exit_code == 1
    assert requested == []


def test_clues_mark_matching_sites_and_build_searches(monkeypatch):
    install(monkeypatch)
    monkeypatch.setattr(cli, "load_settings", Settings)
    result = runner.invoke(
        cli.app, ["username", "jane", "--clues", "has an exists account", "--json"]
    )
    report = json.loads(result.stdout)
    statuses = {r["site"]: r["clue_match"] for r in report["results"]}
    assert statuses == {"Exists": True, "Missing": False, "Blocked": False}
    assert report["searches"][0]["query"] == '"jane"'
    assert any("exists" in search["query"] for search in report["searches"])


def test_clues_never_cause_a_search_to_be_fetched(monkeypatch):
    requested = install(monkeypatch)
    monkeypatch.setattr(cli, "load_settings", Settings)
    runner.invoke(cli.app, ["username", "jane", "--clues", "works at microsoft"])
    assert not [host for host in requested if "duckduckgo" in host]


def test_socials_opens_a_tab_per_major_site(monkeypatch):
    opened = []
    monkeypatch.setattr(cli, "open_urls", opened.extend)
    monkeypatch.setattr(cli, "load_settings", Settings)
    result = runner.invoke(cli.app, ["socials", "jane"])
    assert result.exit_code == 0
    assert "https://www.linkedin.com/in/jane" in opened
    assert "https://www.instagram.com/jane/" in opened


def test_socials_rejects_a_bad_username_without_opening_anything(monkeypatch):
    opened = []
    monkeypatch.setattr(cli, "open_urls", opened.extend)
    result = runner.invoke(cli.app, ["socials", "a/b"])
    assert result.exit_code == 1
    assert opened == []


def use_store(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_store", lambda: ProfileStore(tmp_path / "profiles"))


def test_person_commands_work_together(monkeypatch, tmp_path):
    use_store(monkeypatch, tmp_path)
    added = runner.invoke(
        cli.app,
        ["person", "add", "Jane Doe", "--username", "janed", "--clues", "works at microsoft"],
    )
    assert added.exit_code == 0
    assert "jane-doe" in added.stdout
    assert runner.invoke(cli.app, ["person", "link", "jane-doe", "https://a.test/j"]).exit_code == 0
    shown = json.loads(runner.invoke(cli.app, ["person", "show", "jane-doe", "--json"]).stdout)
    assert shown["usernames"] == ["janed"]
    assert shown["clues"] == ["works at microsoft"]
    assert shown["links"][0]["status"] == "unverified"
    found = runner.invoke(cli.app, ["person", "search", "microsoft", "--json"])
    assert json.loads(found.stdout)[0]["reference"] == "jane-doe"


def test_person_delete_needs_confirmation(monkeypatch, tmp_path):
    use_store(monkeypatch, tmp_path)
    runner.invoke(cli.app, ["person", "add", "Jane"])
    assert runner.invoke(cli.app, ["person", "delete", "jane"], input="n\n").exit_code == 1
    assert (tmp_path / "profiles" / "jane.md").exists()
    assert runner.invoke(cli.app, ["person", "delete", "jane"], input="y\n").exit_code == 0
    assert not (tmp_path / "profiles" / "jane.md").exists()


def test_person_reference_cannot_leave_the_folder(monkeypatch, tmp_path):
    use_store(monkeypatch, tmp_path)
    secret = tmp_path / "secret.md"
    secret.write_text("---\nname: x\n---\n")
    result = runner.invoke(cli.app, ["person", "delete", "../secret", "--yes"])
    assert result.exit_code == 1
    assert secret.exists()


def test_name_command_builds_searches_and_contacts_nothing(monkeypatch):
    requested = install(monkeypatch)
    result = runner.invoke(cli.app, ["name", "Jane Doe", "--clues", "works at microsoft", "--json"])
    assert result.exit_code == 0
    report = json.loads(result.stdout)
    assert report["name"] == "Jane Doe"
    assert "janedoe" in report["possible_usernames"]
    assert any(s["query"] == '"Jane Doe" "microsoft"' for s in report["searches"])
    assert any(p["site"] == "LinkedIn" for p in report["platforms"])
    assert requested == []


def test_name_command_text_warns_about_shared_names(monkeypatch):
    install(monkeypatch)
    result = runner.invoke(cli.app, ["name", "Jane Doe"])
    assert "Other people can share this name" in result.stdout


def test_username_with_a_space_points_to_the_name_command(monkeypatch):
    requested = install(monkeypatch)
    result = runner.invoke(cli.app, ["username", "Jane Doe"])
    assert result.exit_code == 1
    assert "athena osint name" in result.output
    assert requested == []


def test_socials_accepts_a_real_name(monkeypatch):
    opened = []
    monkeypatch.setattr(cli, "open_urls", opened.extend)
    monkeypatch.setattr(cli, "load_settings", Settings)
    assert runner.invoke(cli.app, ["socials", "Jane Doe"]).exit_code == 0
    assert any("keywords=Jane%20Doe" in url for url in opened)


def test_likely_finds_are_labelled_in_the_report(monkeypatch):
    install(monkeypatch)
    catalog = SiteCatalog(
        [
            Site(
                "Loose",
                "sherlock",
                "https://exists.test/{account}",
                "https://exists.test/{account}",
                0,
                "",
                0,
                "",
                source="sherlock",
                rule="status",
            )
        ],
        [],
    )
    monkeypatch.setattr(cli, "load_sites", lambda: catalog)
    result = runner.invoke(cli.app, ["username", "jane"])
    assert "likely" in result.stdout
    assert "Found 1 (1 likely)" in result.stdout


def test_no_sherlock_flag(monkeypatch):
    requested = install(monkeypatch)
    catalog = SiteCatalog(
        [
            Site(
                "Loose",
                "sherlock",
                "https://exists.test/{account}",
                "https://exists.test/{account}",
                0,
                "",
                0,
                "",
                source="sherlock",
                rule="status",
            )
        ],
        [],
    )
    monkeypatch.setattr(cli, "load_sites", lambda: catalog)
    runner.invoke(cli.app, ["username", "jane", "--no-sherlock"])
    assert requested == []


def test_tool_is_available_from_the_main_command():
    result = runner.invoke(build_app(discover()), ["osint", "--help"])
    assert result.exit_code == 0
    assert "username" in result.stdout
