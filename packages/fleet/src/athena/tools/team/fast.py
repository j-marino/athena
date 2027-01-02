"""`athena team` through argparse: no Typer, Rich or Textual, since the hub runs it every time."""

import argparse
import getpass
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from athena.contract import data_envelope
from athena.contract.agent import agent_clean, format_data
from athena.core import agent_output, board, ssh_sign
from athena.domains.fleet import team
from athena.tools.team import github, hub, remote

HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"
ONLY_GITHUB_NAME = "--as goes with --github. On a hub, the owner's invite gives each name."
ONLY_A_PERSON = "Only a person can do this, at a terminal. Ask them to run it."
ERRORS = (team.TeamError, board.BoardError, OSError)
TAILSCALE_SSH_PORT = 22


class _Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="athena team", description="One task board for several people.")
    commands = parser.add_subparsers(dest="command")
    made = {}
    for name, text in (
        ("status", "Who shares this project's board, and when each was last heard from."),
        ("start", "Make this machine the hub for this project's board, or --github: its repo."),
        ("key", "Make your key, and print the public half to send to the board's owner."),
        ("invite", "On the hub, let someone's key use the board for a while."),
        ("join", "Use the board an invite is for, or with --github, the board in its repo."),
        ("remove", "On the hub, end someone's access and give back what they held."),
        ("leave", "Stop using the team's board in this project."),
    ):
        made[name] = commands.add_parser(name, help=text, description=text)
    serve = commands.add_parser("serve-one")
    for made_one in (parser, *made.values()):
        made_one.add_argument("--json", action="store_true", help="Print the result as JSON.")
        made_one.add_argument("--format", choices=agent_output.FORMATS)
    made["start"].add_argument(
        "--address", help="How people reach this machine, like a tailnet name."
    )
    made["start"].add_argument("--port", type=int, help="The port sshd listens on. Not 22.")
    made["start"].add_argument(
        "--github", action="store_true", help="Keep the board in this project's GitHub repo."
    )
    for command in ("start", "join"):
        made[command].add_argument(
            "--as", dest="name", help="Your name on a GitHub board. Random if you don't give one."
        )
    made["invite"].add_argument("name", help="A short name for them, like sam.")
    made["invite"].add_argument("key", nargs="?", help="Their public key, in quotes. Or --github.")
    made["invite"].add_argument("--github", help="A GitHub name: its ed25519 keys are used.")
    made["invite"].add_argument("--address", help="How they reach this machine. Start saves it.")
    made["invite"].add_argument("--port", type=int, help="The port sshd is on. Start saves it.")
    made["invite"].add_argument("--for", dest="length", default="24h", help="Like 24h or 3d.")
    made["invite"].add_argument("--owner", action="store_true", help="They may change any task.")
    made["invite"].add_argument("--host-key", default=HOST_KEY, help="sshd's public host key.")
    made["join"].add_argument("invite", nargs="*", help="The invite, in quotes.")
    made["join"].add_argument(
        "--github", action="store_true", help="Use the board in this project's GitHub repo."
    )
    made["remove"].add_argument("name", help="Who to remove.")
    serve.add_argument("--project", required=True)
    serve.add_argument("--as", dest="name", required=True)
    return parser


def _person() -> None:
    """Only a person at a terminal. An agent's tools, or no terminal, always mean no."""
    if board.known_agent() or not sys.stdin.isatty():
        raise team.TeamError(ONLY_A_PERSON)


def _agree(question: str, word: str) -> None:
    _person()
    print(question)
    if input(f"Type {word} to agree: ").strip() != word:
        raise team.TeamError("Nothing was changed.")


def _no_team_yet(project: Path) -> None:
    if str(project) in board.teams():
        raise team.TeamError("This project already has a team. Leave it first: athena team leave")


def _project_id(project: Path) -> str:
    entry = board.teams().get(str(project), {})
    if entry.get("hub") == "github":
        raise team.TeamError(
            "This project's board is in its GitHub repository, with no hub, so there's no one to "
            "invite. Each person runs: athena team join --github"
        )
    if entry.get("hub") != "here":
        raise team.TeamError("This machine isn't this project's hub. Run it there.")
    return str(entry["id"])


def _check(name: str, result: str, reason: str) -> dict:
    return {"check": name, "result": result, "reason": reason}


def _checklist(where: tuple[str, int] | None) -> list[dict]:
    """What a hub needs, each item ok, failed or skipped, and why. Nothing here changes anything."""
    rows = []
    if where:
        rows.append(_check("address", "ok", f"{where[0]} is saved. Nobody has tried it yet"))
    else:
        rows.append(_check("address", "skipped", "no --address, so invites need one"))
    if where is None:
        rows.append(_check("port", "skipped", "no --port, so invites need one"))
    elif where[1] == TAILSCALE_SSH_PORT:
        rows.append(_check("port", "failed", "22 is where Tailscale SSH answers: use another"))
    else:
        rows.append(_check("port", "ok", f"{where[1]} isn't 22, where Tailscale SSH answers"))
    try:
        team.public_key(Path(HOST_KEY).read_text(encoding="utf-8"))
        rows.append(_check("host key", "ok", HOST_KEY))
    except (OSError, ValueError):
        rows.append(_check("host key", "failed", f"can't read {HOST_KEY}: run this on the hub"))
    why = "Athena can't tell if sshd listens there: see person_runs" if where else "no --port"
    rows.append(_check("sshd", "skipped", why))
    return rows


def _person_runs(where: tuple[str, int] | None) -> list[str]:
    """Commands for a person to run on the hub. Athena never runs them, and never changes sshd."""
    if where is None or where[1] == TAILSCALE_SSH_PORT:
        return []
    return [
        "sudo sshd -T | grep -E '^(port|pubkeyauthentication) '",
        f"printf 'Port 22\\nPort {where[1]}\\n' | sudo tee /etc/ssh/sshd_config.d/athena-team.conf",
        "sudo sshd -t && sudo systemctl reload sshd",
    ]


def _start_github(project: Path, options) -> dict:
    if options.address is not None or options.port is not None:
        raise team.TeamError("--github keeps the board on GitHub, so it takes no address or port.")
    _person()
    _no_team_yet(project)
    url = github.origin(project)
    _agree(github.START_WARNING.format(where=github.where(url)), "yes")
    github.create(project, url, options.name or "")
    return {
        "you": str(board.teams()[str(project)]["name"]),
        "board": f"made on {github.where(url)}, as branch {github.BRANCH}, and it's empty",
        "next": "Each person runs, in their own copy of this project: athena team join --github",
    }


def _start(project: Path, options) -> dict:
    if options.github:
        return _start_github(project, options)
    if options.name:
        raise team.TeamError(ONLY_GITHUB_NAME)
    if (options.address is None) != (options.port is None):
        raise team.TeamError("Give --address and --port together, or neither.")
    where = None if options.address is None else team.address(options.address, options.port)
    return {
        "project": hub.start(project, where),
        "checks": _checklist(where),
        "person_runs": _person_runs(where),
        "next": "Open that port in any firewall, and with SELinux (Fedora) allow it: sudo semanage "
        "port -a -t ssh_port_t -p tcp PORT. Then ask each person for their key "
        "(athena team key), and run: athena team invite NAME --github USER",
    }


def _key(_project: Path, _options) -> dict:
    path = remote.key_file()
    if not path.is_file():
        made = ssh_sign.make_key(path, "athena-team")
        if not made:
            raise team.TeamError(f"Couldn't make a key: {made.reason}")
    key = team.public_key(path.with_name("id_ed25519.pub").read_text(encoding="utf-8"))
    return {
        "public_key": key,
        "fingerprint": ssh_sign.fingerprint(key),
        "next": "Send the public_key line to the board's owner. It isn't a secret.",
    }


def _where(project_id: str, options) -> tuple[str, int]:
    """Where the hub is: as given here, or as `start` saved it. Given here, they win."""
    saved = hub.saved_address(project_id)
    host = options.address or (saved[0] if saved else "")
    port = options.port if options.port is not None else (saved[1] if saved else None)
    if not host or port is None:
        raise team.TeamError(
            "Say where the hub is: athena team start --address HOST --port PORT, or give "
            "--address and --port here."
        )
    return team.address(host, port)


def _github_keys(github: str) -> tuple[list[str], int]:
    """The first few ed25519 keys GitHub publishes for a name, and how many it has in all."""
    from athena.tools.team import github_keys

    github_keys.username(github)
    found = github_keys.ed25519_keys(github_keys.fetch(github))
    if not found:
        raise team.TeamError(
            f"{github} has no ed25519 key on GitHub. Ask for one: they run athena team key, "
            "send the line it prints, and you invite it with: athena team invite NAME KEY"
        )
    return found[: team.MAX_KEYS], len(found)


def _invite(project: Path, options) -> dict:
    project_id = _project_id(project)
    if bool(options.key) == bool(options.github):
        raise team.TeamError("Give their public key, or --github NAME, and not both.")
    team.name(options.name)
    host, port = _where(project_id, options)
    _person()  # Before anything is fetched: an agent never makes a request.
    source = ""
    if options.github:
        keys, total = _github_keys(options.github)
        source = f" from GitHub, as {options.github}"
        if total > len(keys):
            source += f". Only the first {len(keys)} of its {total} ed25519 keys are used"
    else:
        keys = [options.key]
    # ssh-keygen's fingerprint when it's there, else the same one worked out here.
    shown = [hub.fingerprint(key) or team.fingerprint_of(key) for key in keys]
    role = "They may change any task." if options.owner else "They may only change their own tasks."
    plural = "keys" if len(keys) > 1 else "key"
    names = "\n".join(f"  {mark}" for mark in shown)
    _agree(
        f"{options.name}'s {plural}{source}:\n{names}\n"
        f"Check the fingerprints with them. For {options.length}, they may use this board and "
        f"nothing else here. {role}\nThe invite sends them to {host}, port {port}.\n"
        f"This adds {len(keys)} line(s) to {hub.keys_file()}.",
        options.name,
    )
    made = hub.invite(
        project_id,
        options.name,
        keys,
        options.length,
        host=host,
        port=port,
        user=getpass.getuser(),
        hostkey=Path(options.host_key).read_text(encoding="utf-8"),
        owner=options.owner,
    )
    return {
        "invite": team.invite_text(made),
        "keys": shown,
        "until": f"{made.until:%Y-%m-%d %H:%M} UTC",
        "next": "Send them the invite line. Athena doesn't share this machine or the repository: "
        "do that in Tailscale and on GitHub.",
    }


def _join_github(project: Path, options) -> dict:
    if options.invite:
        raise team.TeamError("--github takes no invite: the board is in this project's repository.")
    _person()
    _no_team_yet(project)
    url = github.origin(project)
    _agree(github.JOIN_WARNING.format(where=github.where(url), name=project.name), "yes")
    tasks = github.join(project, url, options.name or "")
    ready = remote.open_board(project, board.teams()[str(project)]).ready(tasks)
    return {
        "you": str(board.teams()[str(project)]["name"]),
        "board": f"ok, {len(tasks)} tasks, kept in {github.where(url)}'s repository",
        "agent": board.known_agent() or "none seen, and none is needed",
        "next": "Tell any agent: athena agent task next --format agent",
        "first_ready": ready[0].id if ready else "none ready yet",
    }


def _join(project: Path, options) -> dict:
    if options.github:
        return _join_github(project, options)
    if options.name:
        raise team.TeamError(ONLY_GITHUB_NAME)
    if not options.invite:
        raise team.TeamError("Give the invite, in quotes, or use --github for a GitHub board.")
    invite = team.read_invite(" ".join(options.invite))
    if not invite.fingerprints and not remote.key_file().is_file():
        raise team.TeamError("Make your key first: athena team key")
    _no_team_yet(project)
    left = invite.until - datetime.now(UTC)
    if left.total_seconds() <= 0:
        raise team.TeamError("That invite has run out. Ask the owner for a new one.")
    key = remote.choose_key(invite)
    through = " through your SSH agent" if key.agent else ""
    _agree(
        f"This lets Athena connect to {invite.host}, port {invite.port}, for the tasks of "
        f"{project.name}. You'll be {invite.name} there, with the key {key.path}{through}.",
        "yes",
    )
    tasks = remote.join(project, invite, key)
    entry = board.teams()[str(project)]
    ready = remote.TeamBoard(project, entry).ready(tasks)
    return {
        "git": "ok" if (project / ".git").exists() else "skipped: this folder isn't a repository",
        "hub": f"ok, {len(tasks)} tasks, and it gives no shell",
        "agent": board.known_agent() or "none seen, and none is needed",
        "until": f"{invite.until:%Y-%m-%d %H:%M} UTC",
        "next": "Tell any agent: athena agent task next --format agent",
        "first_ready": ready[0].id if ready else "none ready yet",
    }


def _remove(project: Path, options) -> dict:
    project_id = _project_id(project)
    _agree(f"This ends {options.name}'s access to the board now.", options.name)
    return {
        "removed": options.name,
        "given_back": hub.remove(project_id, options.name),
        "next": "If you shared this machine or the repository with them, undo that in Tailscale "
        "and on GitHub.",
    }


def _leave(project: Path, _options) -> dict:
    entry = board.teams().get(str(project))
    if not entry or entry.get("hub") == "here":
        raise team.TeamError("This project hasn't joined anyone else's board.")
    if entry.get("hub") == "github":
        left, waiting = github.where(entry["remote"]), github.forget(project, entry)
    else:
        left, waiting = entry["host"], remote.TeamBoard(project, entry).count_waiting()
    hub.remember(project, None)
    return {"left": left, "notes_never_sent": waiting}


def _status(project: Path, _options) -> dict:
    entry = board.teams().get(str(project))
    if not entry:
        return {"board": "only on this machine", "next": "athena team start, or athena team join"}
    if entry.get("hub") == "github":
        here = remote.open_board(project, entry)
        tasks = here.tasks()
        return {
            "board": f"in {github.where(entry['remote'])}'s repository, and it answered",
            "tasks": len(tasks),
            "ready": len(here.ready(tasks)),
        }
    if entry.get("hub") != "here":
        here = remote.TeamBoard(project, entry)
        tasks = here.tasks()
        return {
            "board": f"on {entry['host']}, and it answered",
            "you": entry["name"],
            "until": str(entry["until"]),
            "tasks": len(tasks),
            "ready": len(here.ready(tasks)),
        }
    project_id = str(entry["id"])
    heard, now = hub.heard(project_id), team.stamp(datetime.now(UTC))
    rows = [
        {
            "name": who,
            "role": member["role"],
            "access": "removed"
            if member.get("removed")
            else ("ended" if now >= member["until"] else f"until {member['until']}"),
            "heard_from": team.ago(heard[who]) if who in heard else "never",
        }
        for who, member in hub.members(project_id).items()
    ]
    return {"board": "on this machine, which is the hub", "members": rows}


def _as_text(data: dict) -> str:
    lines = []
    for key, value in data.items():
        if isinstance(value, list) and value and isinstance(value[0], dict):
            lines.append(f"{key}:")
            lines += ["  " + "  ".join(f"{item!s:12}" for item in row.values()) for row in value]
        else:
            shown = ", ".join(map(str, value)) or "none" if isinstance(value, list) else value
            lines.append(f"{key.replace('_', ' ')}: {shown}")
    return "\n".join(lines) + "\n"


def run(options: argparse.Namespace) -> int:
    command = options.command or "status"
    if command == "serve-one":
        return hub.serve_one(options.project, options.name)
    chosen = agent_output.resolve_format(options.format, options.json)
    try:
        data = globals()[f"_{command}"](board.project(), options)
    except ERRORS as exc:
        if chosen == "agent":
            sys.stdout.write(agent_output.error("team", command, str(exc)))
        elif chosen == "json":
            print(
                json.dumps({"schema": "athena.report/1", "status": "error", "errors": [str(exc)]})
            )
        else:
            print(agent_clean(str(exc), 600), file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nNothing was changed.", file=sys.stderr)
        return 1
    if chosen == "json":
        print(json.dumps(data_envelope("team", command, data), ensure_ascii=False, indent=2))
    elif chosen == "agent":
        sys.stdout.write(format_data("team", command, data))
    else:
        sys.stdout.write(_as_text(data))
    return 0


def main(argv: list[str]) -> int:
    try:
        return run(_parser().parse_args(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
