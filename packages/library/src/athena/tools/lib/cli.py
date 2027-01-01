"""`athena lib` in the full CLI. It does exactly what the fast launcher does."""

import sys
from typing import Annotated

import typer

from athena.core.agent_options import JsonOption
from athena.tools.lib import fast

EXAMPLES = """\
Examples:
athena lib preflight fix the wifi driver    what to know before starting
athena lib record attempt "Reloading iwlwifi" --outcome dead_end --avoid "It hangs"
athena lib handoff                          what the last session left for you
athena lib show A-0123456789ab              read an entry before trusting it
athena lib confirm A-0123456789ab --by me   an agent says it held up
athena lib verify A-0123456789ab            a person says it's right
athena lib trust                            read the library a cloned project came with

New entries are unverified. Two agents besides the author confirming one makes it corroborated,
which ranks it higher but still hides its commands until a person verifies it."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)

FormatOption = Annotated[str | None, typer.Option("--format", help="text, json or agent.")]
DetailOption = Annotated[str | None, typer.Option("--detail", help="brief, normal or full.")]
BytesOption = Annotated[int | None, typer.Option("--max-bytes", help="Cut agent output here.")]
RepoOption = Annotated[str | None, typer.Option("--repo", help="The project folder.")]
ScopeOption = Annotated[str | None, typer.Option("--scope", help="personal or project.")]
LimitOption = Annotated[int | None, typer.Option("--limit", help="How many entries at most.")]
SignOption = Annotated[str | None, typer.Option("--sign", help="Also sign it with this SSH key.")]
IdArgument = Annotated[str, typer.Argument(help="An entry id, like A-0123456789ab.")]


def _run(command: str, options: dict) -> None:
    options["format"] = options.pop("fmt")
    options["json"] = options.pop("as_json")
    raise typer.Exit(fast.run(command, options, sys.argv[1:]))


@app.command()
def preflight(
    task: Annotated[list[str] | None, typer.Argument(help="What you're about to do.")] = None,
    repo: RepoOption = None,
    scope: ScopeOption = None,
    limit: LimitOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """What to know before a task."""
    _run("preflight", dict(locals()))


@app.command()
def query(
    terms: Annotated[list[str], typer.Argument(help="Words to look for.")],
    repo: RepoOption = None,
    scope: ScopeOption = None,
    limit: LimitOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Search the library."""
    _run("query", dict(locals()))


@app.command()
def show(
    entry_id: IdArgument,
    repo: RepoOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """One entry in full."""
    _run("show", dict(locals()))


@app.command()
def handoff(
    title: Annotated[
        str, typer.Argument(help="What was being done. With none, it shows the last one.")
    ] = "",
    next: Annotated[
        list[str] | None, typer.Option("--next", help="What to do next. Repeat for more.")
    ] = None,
    watch: Annotated[list[str] | None, typer.Option("--watch", help="What could go wrong.")] = None,
    read: Annotated[
        list[str] | None, typer.Option("--read", help="A file or an entry's id to read first.")
    ] = None,
    did: Annotated[list[str] | None, typer.Option("--did", help="What's finished.")] = None,
    by: Annotated[str, typer.Option("--by", help="Who wrote it.")] = "",
    repo: RepoOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Leave the next session what it needs, or read what the last one left."""
    _run("handoff", dict(locals()))


@app.command()
def record(
    kind: Annotated[str, typer.Argument(help="attempt, finding, decision, playbook or inbox.")],
    title: Annotated[str, typer.Argument(help="One line saying what it's about.")],
    summary: Annotated[str, typer.Option("--summary", help="What happened.")] = "",
    avoid: Annotated[str, typer.Option("--avoid", help="What not to do.")] = "",
    alternative: Annotated[str, typer.Option("--alternative", help="What to do instead.")] = "",
    command_line: Annotated[
        list[str] | None, typer.Option("--command", help="A command. Repeat for more.")
    ] = None,
    body_file: Annotated[
        str | None, typer.Option("--body-file", help="More Markdown from a file, or - for input.")
    ] = None,
    tag: Annotated[list[str] | None, typer.Option("--tag", help="A tag. Repeat for more.")] = None,
    applies_to: Annotated[
        list[str] | None, typer.Option("--applies-to", help="A distro, machine or arch.")
    ] = None,
    anchor: Annotated[
        list[str] | None, typer.Option("--anchor", help="A project file it depends on.")
    ] = None,
    related: Annotated[list[str] | None, typer.Option("--related", help="A related id.")] = None,
    supersedes: Annotated[
        str | None, typer.Option("--supersedes", help="The id this replaces.")
    ] = None,
    outcome: Annotated[str, typer.Option("--outcome", help="dead_end or worked.")] = "",
    probe: Annotated[
        str, typer.Option("--probe", help="A read-only command that verify may re-run.")
    ] = "",
    scope: Annotated[str, typer.Option("--scope", help="personal or project.")] = "personal",
    external: Annotated[
        bool, typer.Option("--external", help="Keep the project's entry outside it.")
    ] = False,
    force: Annotated[bool, typer.Option("--force", help="Save a near-duplicate.")] = False,
    by: Annotated[str, typer.Option("--by", help="Who wrote it.")] = "",
    repo: RepoOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Save a new, unverified entry."""
    _run("record", dict(locals()))


@app.command()
def verify(
    entry_id: IdArgument,
    sign: SignOption = None,
    repo: RepoOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Say an entry is right, after reading it."""
    _run("verify", dict(locals()))


@app.command()
def demote(
    entry_id: IdArgument,
    reason: Annotated[str, typer.Option("--reason", help="What went wrong.")] = "",
    sign: SignOption = None,
    repo: RepoOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Say an entry didn't hold up."""
    _run("demote", dict(locals()))


@app.command()
def confirm(
    entry_ids: Annotated[list[str], typer.Argument(help="Entry ids that held up.")],
    by: Annotated[str, typer.Option("--by", help="Who says so.")] = "",
    reason: Annotated[str, typer.Option("--reason", help="How it held up.")] = "",
    repo: RepoOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """An agent says notes it relied on held up. Two others, and a note is corroborated."""
    _run("confirm", dict(locals()))


@app.command()
def trust(
    path: Annotated[str | None, typer.Argument(help="The project. Default: this one.")] = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Let a cloned project's library be read."""
    _run("trust", dict(locals()))


@app.command()
def gc(
    purge: Annotated[bool, typer.Option("--purge", help="Delete archived files.")] = False,
    scope: ScopeOption = None,
    repo: RepoOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Archive unverified entries after 21 days."""
    _run("gc", dict(locals()))


@app.command()
def sync(
    remote: Annotated[
        list[str] | None, typer.Option("--remote", help="A Git address to add. Repeat for more.")
    ] = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Commit and exchange the personal library with Git."""
    _run("sync", dict(locals()))


@app.command()
def status(
    repo: RepoOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = None,
    max_bytes: BytesOption = None,
) -> None:
    """Counts, rejected files and hidden projects."""
    _run("status", dict(locals()))
