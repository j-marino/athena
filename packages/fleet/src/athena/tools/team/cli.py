"""The same `athena team` commands on the main command line, so help and the manual list them."""

from typing import Annotated

import typer

from athena.core.agent_options import Format, FormatOption, JsonOption
from athena.tools.team import fast

EXAMPLES = """\
Examples:
athena team start --address hub.example.ts.net --port 2222  on the hub, once: saved for invites
athena team start --github                  in a project with an origin: the board goes in its repo
athena team join --github                   each teammate, in their copy: joins that board
athena team key                             each teammate: make a key, and send the line it prints
athena team invite sam --github samhub      on the hub: their GitHub keys, after you confirm them
athena team invite sam "ssh-ed25519 AAAA…"  or one key: prints an invite to send back
athena team join "athena-team/1 host=…"     the teammate, in their copy of the project
athena agent task next                      then everyone's agents take tasks from one board
athena team remove sam                      on the hub, when it's over

The hub is a machine of yours that runs sshd. A teammate's key can ask its board and do nothing
else: no shell, no files and no forwarding. Tailscale SSH takes over port 22 and ignores that
limit, so use another port. Joining checks it, and refuses a hub that would give a shell."""
NameOption = Annotated[
    str | None, typer.Option("--as", help="Your name on a GitHub board. Random if not given.")
]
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
def start(
    address: Annotated[
        str | None, typer.Option("--address", help="How people reach this machine.")
    ] = None,
    port: Annotated[
        int | None, typer.Option("--port", help="The port sshd listens on. Not 22.")
    ] = None,
    github: Annotated[
        bool, typer.Option("--github", help="Keep the board in this project's GitHub repo.")
    ] = False,
    name: NameOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
) -> None:
    """Make this machine the hub that keeps this project's board, or with --github, the board in
    its GitHub repository. Asks a person first."""
    options = [] if address is None else [f"--address={address}"]
    options += [] if port is None else [f"--port={port}"]
    options += ["--github"] if github else []
    options += [f"--as={name}"] if name else []
    _run("start", as_json, fmt, *options)


@app.command()
def key(as_json: JsonOption = False, fmt: FormatOption = None) -> None:
    """Make your key, and print the public half to send to the board's owner."""
    _run("key", as_json, fmt)


@app.command()
def invite(
    name: Annotated[str, typer.Argument(help="A short name for them, like sam.")],
    public_key: Annotated[
        str | None, typer.Argument(help="Their public key, in quotes. Or use --github.")
    ] = None,
    github: Annotated[
        str | None, typer.Option("--github", help="Their GitHub name: its ed25519 keys are used.")
    ] = None,
    address: Annotated[
        str | None, typer.Option("--address", help="How they reach this machine. Start saves it.")
    ] = None,
    port: Annotated[
        int | None, typer.Option("--port", help="The port sshd is on. Start saves it.")
    ] = None,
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
    options = [f"--for={length}", f"--host-key={host_key}", *extra]
    options += [] if github is None else [f"--github={github}"]
    options += [] if address is None else [f"--address={address}"]
    options += [] if port is None else [f"--port={port}"]
    words = [name] + ([] if public_key is None else [public_key])
    _run("invite", as_json, fmt, *options, "--", *words)


@app.command()
def join(
    invite: Annotated[list[str] | None, typer.Argument(help="The invite, in quotes.")] = None,
    github: Annotated[
        bool, typer.Option("--github", help="Use the board in this project's GitHub repo.")
    ] = False,
    name: NameOption = None,
    as_json: JsonOption = False,
    fmt: FormatOption = None,
) -> None:
    """Use the board an invite is for, in this project, or with --github, the board in its GitHub
    repository. Asks a person first."""
    options = ["--github"] if github else []
    options += [f"--as={name}"] if name else []
    _run("join", as_json, fmt, *options, "--", *(invite or []))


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
