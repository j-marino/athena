"""Command-line interface for the web tool."""

import json
import sys
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.contract import data_envelope
from athena.core.report import DetailsOption, print_findings, print_json
from athena.tools.web import scope
from athena.tools.web.client import DEFAULT_RATE
from athena.tools.web.discover import DiscoverError, discover
from athena.tools.web.inspect import InspectError, inspect_url

EXAMPLES = """\
Examples:
athena web scope add challenge.ctf                     say you're allowed to test a host
athena web inspect http://challenge.ctf:8080/          headers, cookies, robots.txt and more
athena web discover http://challenge.ctf:8080/ -x php  look for pages nothing links to
athena web discover URL -w raft-medium-directories     with another wordlist

Only test sites you're allowed to, like a CTF's challenge servers."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
scope_app = typer.Typer(no_args_is_help=True)
app.add_typer(scope_app, name="scope", help="The hosts you're allowed to test.")
console = Console()
err_console = Console(stderr=True)
UrlArgument = Annotated[str, typer.Argument(metavar="URL", help="A page, like http://host:8080/.")]
InsecureOption = Annotated[
    bool, typer.Option("--insecure", help="Accept any TLS certificate, as CTFs often self-sign.")
]
RateOption = Annotated[float, typer.Option("--rate", help="Requests a second, at most.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
PREAMBLE = (
    "Only test sites you're allowed to, like a CTF's challenge servers or your own. Testing "
    "other sites can be illegal, even just looking for hidden pages."
)


@app.callback()
def main() -> None:
    """Look at web challenges: a page's hidden clues, and pages that aren't linked anywhere.

    Athena only contacts hosts you've added to your scope.
    """


def _fail(message: str) -> None:
    err_console.print(Text(f"Error: {message}", style="red"))
    raise typer.Exit(1)


def _ensure_in_scope(url: str) -> None:
    try:
        host = scope.host_of(url)
    except scope.ScopeError as exc:
        _fail(str(exc))
    if scope.in_scope(url):
        return
    err_console.print(Text(PREAMBLE, style="yellow"))
    if not sys.stdin.isatty():
        _fail(f"{host} isn't in your scope. Add it with 'athena web scope add {host}'.")
    if not typer.confirm(f"Are you allowed to test {host}? Add it to your scope?"):
        raise typer.Exit(1)
    scope.add(host)


@app.command()
def inspect(
    url: UrlArgument,
    flag_prefix: Annotated[str, typer.Option("--flag-prefix", help="The flag prefix.")] = "",
    insecure: InsecureOption = False,
    as_json: JsonOption = False,
    details: DetailsOption = False,
) -> None:
    """Read a page, its headers and cookies, robots.txt and a few more files, for clues."""
    _ensure_in_scope(url)
    try:
        findings = sorted(
            inspect_url(url, flag_prefix, insecure=insecure), key=lambda item: item.order
        )
    except (InspectError, scope.ScopeError) as exc:
        _fail(str(exc))
    if as_json:
        print_json(console, findings, "web", "inspect")
    else:
        print_findings(console, findings, details=details)


@app.command("discover")
def discover_paths(
    url: UrlArgument,
    wordlist: Annotated[
        str | None,
        typer.Option("--wordlist", "-w", help="A wordlist name or file. Default: web-content."),
    ] = None,
    extensions: Annotated[
        str, typer.Option("--ext", "-x", help="Extensions to try too, like php,txt,bak.")
    ] = "",
    rate: RateOption = DEFAULT_RATE,
    threads: Annotated[int, typer.Option("--threads", help="Requests at once.")] = 8,
    insecure: InsecureOption = False,
    as_json: JsonOption = False,
    details: DetailsOption = False,
) -> None:
    """Look for pages that aren't linked anywhere, using a wordlist."""
    _ensure_in_scope(url)
    found = []
    try:
        with console.status("Starting...") as status:

            def progress(done: int, total: int) -> None:
                status.update(f"{done:,} of {total:,} paths, {len(found)} found")

            for finding in discover(
                url,
                wordlist,
                [item.strip() for item in extensions.split(",")],
                insecure=insecure,
                rate=rate,
                threads=threads,
                progress=progress,
            ):
                found.append(finding)
    except (DiscoverError, scope.ScopeError) as exc:
        _fail(str(exc))
    except KeyboardInterrupt:
        err_console.print("Stopped.")
    found.sort(key=lambda item: item.order)
    if as_json:
        print_json(console, found, "web", "discover")
    else:
        print_findings(console, found, "Nothing found.", details=details)


@scope_app.command("list")
def scope_list(as_json: JsonOption = False) -> None:
    """List the hosts in your scope."""
    hosts = scope.hosts()
    if as_json:
        typer.echo(json.dumps(data_envelope("web", "scope list", list(hosts)), indent=2))
        return
    if not hosts:
        console.print("Your scope is empty. Add a host with 'athena web scope add HOST'.")
    for host in hosts:
        console.print(host, markup=False, highlight=False)


@scope_app.command("add")
def scope_add(host: Annotated[str, typer.Argument(help="A host or URL.")]) -> None:
    """Add a host you're allowed to test, like a CTF's challenge server."""
    try:
        added = scope.add(host)
    except scope.ScopeError as exc:
        _fail(str(exc))
    console.print(f"Added {added}. {PREAMBLE}", markup=False, highlight=False)


@scope_app.command("remove")
def scope_remove(host: Annotated[str, typer.Argument(help="A host or URL.")]) -> None:
    """Remove a host from your scope."""
    try:
        removed = scope.remove(host)
    except scope.ScopeError as exc:
        _fail(str(exc))
    console.print(f"Removed {removed}.", markup=False, highlight=False)
