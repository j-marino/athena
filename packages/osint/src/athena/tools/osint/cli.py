"""Command-line interface for the OSINT tool."""

import asyncio
import json
import os
import shlex
import subprocess
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from athena.core.browser import MAX_TABS, BrowserError, open_urls
from athena.core.disclaimer import DISCLAIMER
from athena.core.sanitize import sanitize
from athena.tools.osint.lookup import LookupResult, UsernameError, lookup, validate_username
from athena.tools.osint.names import InvalidNameError, is_name, username_variants, validate_name
from athena.tools.osint.profiles import CONFIRMED, UNVERIFIED, Profile, ProfileError, ProfileStore
from athena.tools.osint.settings import SettingsError, load_settings
from athena.tools.osint.sites import (
    SiteCatalog,
    SitesError,
    default_cache_path,
    load_sites,
    sherlock_cache_path,
    update_sherlock,
    update_sites,
)
from athena.tools.osint.smart import SearchLink, build_searches, clue_matches, parse_clues

EXAMPLES = """\
Examples:
athena osint username janedoe   where the username exists, across hundreds of sites
athena osint name "Jane Doe"    searches to try for a real name (contacts no sites)
athena osint socials janedoe    open the big social sites in your browser
athena osint person list        your saved people profiles

Only look up people you have a good reason to. A matching name isn't proof of who it is."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
person_app = typer.Typer(no_args_is_help=True, help="Manage saved people profiles.")
app.add_typer(person_app, name="person")
console = Console()
err_console = Console(stderr=True)

SAME_NAME_NOTE = "An account with this name exists. It isn't necessarily the same person."
LIKELY_NOTE = "Likely finds come from looser checks, so open them to be sure."
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]


def _fail(message: str) -> None:
    err_console.print(Text(f"Error: {message}", style="red"))
    raise typer.Exit(1)


def _store() -> ProfileStore:
    return ProfileStore()


@app.command()
def username(
    name: Annotated[str, typer.Argument(metavar="USERNAME", help="The username to look up.")],
    clues: Annotated[
        str,
        typer.Option(help='What you know, like "works at microsoft, has a binance account".'),
    ] = "",
    category: Annotated[str | None, typer.Option(help="Only check this site category.")] = None,
    no_sherlock: Annotated[
        bool, typer.Option("--no-sherlock", help="Only use sites with stricter checks.")
    ] = False,
    as_json: JsonOption = False,
) -> None:
    """Find where a username exists, guided by optional clues."""
    if is_name(name):
        _fail(f'"{name}" has a space, so it can\'t be a username. Try: athena osint name "{name}"')
    try:
        name = validate_username(name)
        catalog = load_sites()
        settings = load_settings()
    except (UsernameError, SitesError, SettingsError) as exc:
        _fail(str(exc))
    if category:
        catalog = catalog.in_category(category)
    if no_sherlock:
        catalog = catalog.without_sherlock()
    if catalog.warning:
        err_console.print(Text(f"Warning: {catalog.warning}", style="yellow"))
    parsed = parse_clues(clues)
    matched = clue_matches(parsed, catalog)
    searches = build_searches([name], parsed, settings.search_url) if parsed else []
    if as_json:
        results = asyncio.run(_collect(name, catalog))
    else:
        with console.status(f"Checking {len(catalog.checkable)} sites...", spinner="dots"):
            results = asyncio.run(_collect(name, catalog))
    _report(name, catalog, results, searches, matched, as_json)


@app.command("name")
def name_command(
    full_name: Annotated[str, typer.Argument(metavar="NAME", help='A name, like "Jane Doe".')],
    clues: Annotated[str, typer.Option(help="What you know, separated by commas.")] = "",
    as_json: JsonOption = False,
) -> None:
    """Build searches for a real name. This contacts no sites."""
    try:
        full_name = validate_name(full_name)
        settings = load_settings()
    except (InvalidNameError, SettingsError) as exc:
        _fail(str(exc))
    searches = build_searches([full_name], parse_clues(clues), settings.search_url)
    platforms = settings.major_name_links(full_name)
    variants = username_variants(full_name)
    if as_json:
        report = {
            "name": full_name,
            "searches": [{"query": s.query, "url": s.url} for s in searches],
            "platforms": [{"site": site, "url": url} for site, url in platforms],
            "possible_usernames": variants,
        }
        console.file.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return
    console.print(Text("Search each platform in your browser:", style="bold"))
    for site, url in platforms:
        console.print(Text(f"  {site}: {url}"))
    console.print()
    console.print(Text("Web searches:", style="bold"))
    for search in searches:
        console.print(Text(f"  {search.query}"))
        console.print(Text(f"    {search.url}", style="dim"))
    if variants:
        console.print()
        console.print(Text("Usernames they might use, to check with `athena osint username`:"))
        console.print(Text("  " + ", ".join(variants), style="bold"))
    console.print()
    console.print(Text("Other people can share this name, so check before relying on a result."))
    console.print(Text(DISCLAIMER, style="dim"))


@app.command()
def socials(
    name: Annotated[
        str, typer.Argument(metavar="NAME_OR_USERNAME", help="A username, or a real name.")
    ],
) -> None:
    """Open the major social sites, each in its own browser tab."""
    try:
        settings = load_settings()
        if is_name(name):
            links = settings.major_name_links(validate_name(name))
        else:
            links = settings.major_links(validate_username(name))
        open_urls([url for _site, url in links][:MAX_TABS])
    except (InvalidNameError, UsernameError, SettingsError, BrowserError) as exc:
        _fail(str(exc))
    console.print(f"Opened {min(len(links), MAX_TABS)} tabs in your browser.", markup=False)


@app.command("update-sites")
def update_sites_command() -> None:
    """Download the latest site list."""
    try:
        update_sites()
        update_sherlock(sherlock_cache_path(default_cache_path()))
        count = len(load_sites().checkable)
    except SitesError as exc:
        _fail(str(exc))
    console.print(f"Site lists updated: {count} sites can be checked automatically.", markup=False)


async def _collect(name: str, catalog: SiteCatalog) -> list[LookupResult]:
    return [result async for result in lookup(name, catalog.checkable)]


def _report(
    name: str,
    catalog: SiteCatalog,
    results: list[LookupResult],
    searches: list[SearchLink],
    matched: set[str],
    as_json: bool,
) -> None:
    manual = [
        {"site": site.name, "url": site.url_for(name), "clue_match": site.name in matched}
        for site in catalog.manual
    ]
    if as_json:
        report = {
            "username": name,
            "results": [{**r.to_dict(), "clue_match": r.site in matched} for r in results],
            "manual": manual,
            "searches": [{"query": s.query, "url": s.url} for s in searches],
        }
        console.file.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return

    # Finds come last, so they're still on screen after the long list of links to check by hand.
    if manual:
        console.print(Text("Check these yourself. Athena doesn't contact them:", style="bold"))
        for entry in manual:
            mark = " ★" if entry["clue_match"] else ""
            console.print(Text(f"  {entry['site']}{mark}: {entry['url']}"))
        console.print()

    if searches:
        console.print(Text("Web searches built from your clues:", style="bold"))
        for search in searches:
            console.print(Text(f"  {search.query}"))
            console.print(Text(f"    {search.url}", style="dim"))
        console.print()

    found = sorted(
        (r for r in results if r.status == "found"),
        key=lambda r: (r.site not in matched, r.is_likely_only, r.site.casefold()),
    )
    if found:
        table = Table(title=f"Accounts named {name}", title_justify="left")
        table.add_column("Site")
        table.add_column("Status")
        table.add_column("Category")
        table.add_column("Link")
        for result in found:
            mark = " ★" if result.site in matched else ""
            confidence = "likely" if result.is_likely_only else "exists"
            table.add_row(
                Text(result.site + mark), Text(confidence), Text(result.category), Text(result.url)
            )
        console.print(table)
        console.print(Text(SAME_NAME_NOTE, style="dim"))
        if any(result.is_likely_only for result in found):
            console.print(Text(LIKELY_NOTE, style="dim"))
    else:
        console.print(f"No accounts named {name} were confirmed.", markup=False)

    unknown = sum(result.status == "unknown" for result in results)
    missing = sum(result.status == "not_found" for result in results)
    likely = sum(result.is_likely_only for result in found)
    found_text = f"Found {len(found)} ({likely} likely)" if likely else f"Found {len(found)}"
    console.print(Text(f"{found_text}, not found {missing}, unclear {unknown}.", style="dim"))
    console.print(Text(DISCLAIMER, style="dim"))


def _print_person(profile: Profile) -> None:
    console.print(Text(sanitize(profile.name), style="bold"))
    console.print(Text(f"Reference: {profile.slug}", style="dim"))
    if profile.usernames:
        console.print(Text("Usernames: " + ", ".join(profile.usernames)))
    if profile.clues:
        console.print(Text("Clues: " + "; ".join(profile.clues)))
    for link in profile.links:
        console.print(Text(f"  [{link.status}] {sanitize(link.url)} ({sanitize(link.source)})"))
    if profile.notes:
        console.print()
        console.print(Text(sanitize(profile.notes)))


def _person_dict(profile: Profile) -> dict:
    return {
        "reference": profile.slug,
        "name": profile.name,
        "usernames": profile.usernames,
        "clues": profile.clues,
        "links": [vars(link) for link in profile.links],
        "notes": profile.notes,
    }


@person_app.command("add")
def person_add(
    name: Annotated[str, typer.Argument(help="The person's name.")],
    usernames: Annotated[list[str] | None, typer.Option("--username", help="A username.")] = None,
    clues: Annotated[str, typer.Option(help="What you know, separated by commas.")] = "",
    notes: Annotated[str, typer.Option(help="Free-form notes.")] = "",
) -> None:
    """Create a profile."""
    try:
        checked = [validate_username(value) for value in usernames or []]
        profile = _store().create(name, checked, [c.text for c in parse_clues(clues)], notes)
    except (ProfileError, UsernameError) as exc:
        _fail(str(exc))
    console.print(Text(f"Created {profile.name} (reference: {profile.slug})."))


@person_app.command("list")
def person_list(as_json: JsonOption = False) -> None:
    """List all profiles."""
    profiles, errors = _store().load_all()
    _print_people(profiles, as_json)
    for slug, reason in errors.items():
        err_console.print(Text(f"Warning: couldn't read {slug}: {reason}", style="yellow"))


@person_app.command("search")
def person_search(
    query: Annotated[str, typer.Argument(help="Words to find in any field.")],
    as_json: JsonOption = False,
) -> None:
    """Find profiles containing every word of a search."""
    _print_people(_store().search(query), as_json)


def _print_people(profiles: list[Profile], as_json: bool) -> None:
    if as_json:
        console.file.write(json.dumps([_person_dict(p) for p in profiles], indent=2) + "\n")
        return
    if not profiles:
        console.print("No profiles found.", markup=False)
    for profile in profiles:
        console.print(Text(f"{profile.slug}: {sanitize(profile.name)}"))


@person_app.command("show")
def person_show(
    reference: Annotated[str, typer.Argument(help="The profile's reference.")],
    as_json: JsonOption = False,
) -> None:
    """Show one profile."""
    try:
        profile = _store().get(reference)
    except ProfileError as exc:
        _fail(str(exc))
    if as_json:
        console.file.write(json.dumps(_person_dict(profile), indent=2) + "\n")
    else:
        _print_person(profile)


@person_app.command("link")
def person_link(
    reference: Annotated[str, typer.Argument(help="The profile's reference.")],
    url: Annotated[str, typer.Argument(help="The link to add.")],
    confirmed: Annotated[bool, typer.Option("--confirmed", help="You've verified it.")] = False,
) -> None:
    """Add a link to a profile. It starts as unverified unless you say otherwise."""
    status = CONFIRMED if confirmed else UNVERIFIED
    try:
        _store().add_link(reference, url, status=status)
    except ProfileError as exc:
        _fail(str(exc))
    console.print(f"Added as {status}.", markup=False)


@person_app.command("edit")
def person_edit(
    reference: Annotated[str, typer.Argument(help="The profile's reference.")],
) -> None:
    """Open a profile in your editor."""
    store = _store()
    try:
        store.get(reference)
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "nano"
        subprocess.run([*shlex.split(editor), str(store.path_for(reference))], check=False)
        store.get(reference)
    except (ProfileError, OSError) as exc:
        _fail(str(exc))


@person_app.command("delete")
def person_delete(
    reference: Annotated[str, typer.Argument(help="The profile's reference.")],
    yes: Annotated[bool, typer.Option("--yes", help="Don't ask for confirmation.")] = False,
) -> None:
    """Permanently delete a profile."""
    store = _store()
    try:
        profile = store.get(reference)
        if not yes and not typer.confirm(f"Permanently delete {sanitize(profile.name)}?"):
            raise typer.Exit(1)
        store.delete(reference)
    except ProfileError as exc:
        _fail(str(exc))
    console.print("Deleted.", markup=False)
