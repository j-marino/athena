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
from athena.tools.team import hub, remote

HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"
ONLY_A_PERSON = "Only a person can do this, at a terminal. Ask them to run it."
ERRORS = (team.TeamError, board.BoardError, OSError)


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
        ("start", "Make this machine the hub that keeps this project's board."),
        ("key", "Make your key, and print the public half to send to the board's owner."),
        ("invite", "On the hub, let someone's key use the board for a while."),
        ("join", "Use the board an invite is for, in this project."),
        ("remove", "On the hub, end someone's access and give back what they held."),
        ("leave", "Stop using the team's board in this project."),
    ):
        made[name] = commands.add_parser(name, help=text, description=text)
    serve = commands.add_parser("serve-one")
    for made_one in (parser, *made.values()):
        made_one.add_argument("--json", action="store_true", help="Print the result as JSON.")
        made_one.add_argument("--format", choices=agent_output.FORMATS)
    made["invite"].add_argument("name", help="A short name for them, like sam.")
    made["invite"].add_argument("key", help="Their public key, in quotes.")
    made["invite"].add_argument("--address", required=True, help="How they reach this machine.")
    made["invite"].add_argument("--port", type=int, required=True, help="The port sshd is on.")
    made["invite"].add_argument("--for", dest="length", default="24h", help="Like 24h or 3d.")
    made["invite"].add_argument("--owner", action="store_true", help="They may change any task.")
    made["invite"].add_argument("--host-key", default=HOST_KEY, help="sshd's public host key.")
    made["join"].add_argument("invite", nargs="+", help="The invite, in quotes.")
    made["remove"].add_argument("name", help="Who to remove.")
    serve.add_argument("--project", required=True)
    serve.add_argument("--as", dest="name", required=True)
    return parser


def _agree(question: str, word: str) -> None:
    """A person typing one word. An agent's tools, or no terminal, always mean no."""
    if board.known_agent() or not sys.stdin.isatty():
        raise team.TeamError(ONLY_A_PERSON)
    print(question)
    if input(f"Type {word} to agree: ").strip() != word:
        raise team.TeamError("Nothing was changed.")


def _project_id(project: Path) -> str:
    entry = board.teams().get(str(project), {})
    if entry.get("hub") != "here":
        raise team.TeamError("This machine isn't this project's hub. Run it there.")
    return str(entry["id"])


def _start(project: Path, _options) -> dict:
    return {
        "project": hub.start(project),
        "next": "Ask each person for their key (athena team key), then run: athena team invite",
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


def _invite(project: Path, options) -> dict:
    project_id, mark = _project_id(project), hub.fingerprint(options.key)
    team.name(options.name)
    role = "They may change any task." if options.owner else "They may only change their own tasks."
    _agree(
        f"{options.name}'s key is {mark}. Check that with them.\nFor {options.length}, it may use "
        f"this board and nothing else here. {role}\nThis adds one line to {hub.keys_file()}.",
        options.name,
    )
    made = hub.invite(
        project_id,
        options.name,
        options.key,
        options.length,
        host=options.address,
        port=options.port,
        user=getpass.getuser(),
        hostkey=Path(options.host_key).read_text(encoding="utf-8"),
        owner=options.owner,
    )
    return {
        "invite": team.invite_text(made),
        "until": f"{made.until:%Y-%m-%d %H:%M} UTC",
        "next": "Send them the invite line. Athena doesn't share this machine or the repository: "
        "do that in Tailscale and on GitHub.",
    }


def _join(project: Path, options) -> dict:
    invite = team.read_invite(" ".join(options.invite))
    if not remote.key_file().is_file():
        raise team.TeamError("Make your key first: athena team key")
    if str(project) in board.teams():
        raise team.TeamError("This project already has a team. Leave it first: athena team leave")
    left = invite.until - datetime.now(UTC)
    if left.total_seconds() <= 0:
        raise team.TeamError("That invite has run out. Ask the owner for a new one.")
    _agree(
        f"This lets Athena connect to {invite.host}, port {invite.port}, for the tasks of "
        f"{project.name}. You'll be {invite.name} there.",
        "yes",
    )
    tasks = remote.join(project, invite)
    return {
        "git": "ok" if (project / ".git").exists() else "skipped: this folder isn't a repository",
        "hub": f"ok, {len(tasks)} tasks, and it gives no shell",
        "agent": board.known_agent() or "none seen, and none is needed",
        "until": f"{invite.until:%Y-%m-%d %H:%M} UTC",
        "next": "athena agent task next",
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
    waiting = remote.TeamBoard(project, entry).count_waiting()
    hub.remember(project, None)
    return {"left": entry["host"], "notes_never_sent": waiting}


def _status(project: Path, _options) -> dict:
    entry = board.teams().get(str(project))
    if not entry:
        return {"board": "only on this machine", "next": "athena team start, or athena team join"}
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
