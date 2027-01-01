"""The same `athena team` commands on the main command line, so help and the manual list them."""

from typing import Annotated

import typer

from athena.core.agent_options import Format, FormatOption, JsonOption
from athena.tools.team import fast

EXAMPLES = """\
Examples:
athena team start                           on the hub, in the project's folder
athena team key                             each teammate: make a key, and send the line it prints
athena team invite sam "ssh-ed25519 AAAA…" --address hub.example.ts.net --port 2222 --for 24h
                                            on the hub: prints an invite to send back
athena team join "athena-team/1 host=…"     the teammate, in their copy of the project
athena agent task next                      then everyone's agents take tasks from one board
athena team remove sam                      on the hub, when it's over

The hub is a machine of yours that runs sshd. A teammate's key can ask its board and do nothing
else: no shell, no files and no forwarding. Tailscale SSH takes over port 22 and ignores that
limit, so use another port. Joining checks it, and refuses a hub that would give a shell."""
app = typer.Typer(invoke_without_command=True, epilog=EXAMPLES)


def _run(command: str, as_json: bool, fmt: Format | None, *words: str) -> None:
    flags = (["--json"] if as_json else []) + (["--format", fmt.value] if fmt else [])
    raise typer.Exit(fast.main([command, *flags, *words]))


@app.callback()
def main(ctx: typer.Context, as_json: JsonOption = False, fmt: FormatOption = None) -> None:
    """Who shares this project's board, and when each was last heard from."""
    if ctx.invoked_subcommand is None:
        _run("status", as_json, fmt)


@app.command()
def status(as_json: JsonOption = False, fmt: FormatOption = None) -> None:
    """Who shares this project's board, and when each was last heard from."""
    _run("status", as_json, fmt)


@app.command()
def start(as_json: JsonOption = False, fmt: FormatOption = None) -> None:
    """Make this machine the hub that keeps this project's board."""
    _run("start", as_json, fmt)


@app.command()
def key(as_json: JsonOption = False, fmt: FormatOption = None) -> None:
    """Make your key, and print the public half to send to the board's owner."""
    _run("key", as_json, fmt)


@app.command()
def invite(
    name: Annotated[str, typer.Argument(help="A short name for them, like sam.")],
    public_key: Annotated[str, typer.Argument(help="Their public key, in quotes.")],
    address: Annotated[str, typer.Option("--address", help="How they reach this machine.")],
    port: Annotated[int, typer.Option("--port", help="The port sshd is on. Not Tailscale's 22.")],
    length: Annotated[str, typer.Option("--for", help="How long, like 24h or 3d.")] = "24h",
    owner: Annotated[bool, typer.Option("--owner", help="They may change any task.")] = False,
    host_key: Annotated[
        str, typer.Option("--host-key", help="sshd's public host key.")
    ] = fast.HOST_KEY,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
) -> None:
    """On the hub, let someone's key use the board for a while. Asks a person first."""
    extra = ["--owner"] if owner else []
    options = (f"--address={address}", f"--port={port}", f"--for={length}")
    _run("invite", as_json, fmt, *options, f"--host-key={host_key}", *extra, "--", name, public_key)


@app.command()
def join(
    invite: Annotated[list[str], typer.Argument(help="The invite, in quotes.")],
    as_json: JsonOption = False,
    fmt: FormatOption = None,
) -> None:
    """Use the board an invite is for, in this project. Asks a person first."""
    _run("join", as_json, fmt, "--", *invite)


@app.command()
def remove(
    name: Annotated[str, typer.Argument(help="Who to remove.")],
    as_json: JsonOption = False,
    fmt: FormatOption = None,
) -> None:
    """On the hub, end someone's access and give back what they held. Asks a person first."""
    _run("remove", as_json, fmt, "--", name)


@app.command()
def leave(as_json: JsonOption = False, fmt: FormatOption = None) -> None:
    """Stop using the team's board in this project."""
    _run("leave", as_json, fmt)


@app.command("serve-one")
def serve_one(
    project: Annotated[str, typer.Option("--project", help="The project's id.")],
    name: Annotated[str, typer.Option("--as", help="The member whose key it is.")],
) -> None:
    """Answer one request from a member. sshd runs this, tied to their key."""
    raise typer.Exit(fast.main(["serve-one", f"--project={project}", f"--as={name}"]))
