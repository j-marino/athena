"""The hub: the one machine that decides who holds each task. Stdlib only.

`sshd` is already running, and it starts `athena team serve-one` for each request, which takes the
board's lock, writes one line and ends. The member's name comes from the key they used, in the
command their key is tied to, and never from what they send.
"""

import fcntl
import json
import os
import re
import secrets
import shutil
import signal
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from athena.core import board, settings, ssh_sign
from athena.domains.fleet import team
from athena.domains.fleet.team import TeamError

MAX_REQUEST = 128 * 1024  # A whole plan fits.
MAX_WHOLE = 256 * 1024
READ_SECONDS = 10
NO_SHELL = "This key only reaches the task board."
CHANGES = ("next", "claim", "note", "done", "block", "release")
_REQUEST = re.compile(r"[0-9a-f]{32}")
_AGENT = re.compile(r"[a-z0-9-]{1,20}")


def root() -> Path:
    return settings.data_dir() / "team"


def folder(project_id: str) -> Path:
    return root() / team.project(project_id)


def keys_file() -> Path:
    return Path.home() / ".ssh" / "authorized_keys"


def write(path: Path, text: str, mode: int = 0o600) -> None:
    """The whole file or none of it, so a full disk never leaves half a keys file."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(6)}")
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(temp, flags, mode), "w", encoding="utf-8") as opened:
            opened.write(text)
            opened.flush()
            os.fsync(opened.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def members(project_id: str) -> dict[str, dict]:
    try:
        text = (folder(project_id) / "members.json").read_text(encoding="utf-8")
        found = json.loads(text)
        return {str(who): dict(entry) for who, entry in found.items()}
    except FileNotFoundError:
        raise TeamError("This machine isn't that project's hub.") from None
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        raise TeamError("The hub's list of members can't be read.") from exc


@contextmanager
def _changing(project_id: str) -> Iterator[dict[str, dict]]:
    """The members, saved when this ends, with any other change held off."""
    place = folder(project_id)
    with os.fdopen(os.open(place / "lock", os.O_RDWR | os.O_CREAT, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        found = members(project_id)
        yield found
        write(place / "members.json", json.dumps(found, indent=1) + "\n")


def remember(project: Path, entry: dict | None) -> None:
    """Say which board a project's folder uses, or with None, that it has its own again."""
    found = board.teams()
    found.pop(str(project), None)
    if entry:
        found[str(project)] = entry
    write(board.teams_file(), json.dumps({"projects": found}, indent=1) + "\n")


def save_address(project_id: str, where: tuple[str, int]) -> None:
    """Where this hub can be reached, for invites to use. It stays in the hub's own folder."""
    host, port = team.address(*where)
    write(folder(project_id) / "address.json", json.dumps({"host": host, "port": port}) + "\n")


def saved_address(project_id: str) -> tuple[str, int] | None:
    try:
        found = json.loads((folder(project_id) / "address.json").read_text(encoding="utf-8"))
        return team.address(str(found["host"]), int(found["port"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def start(project: Path, where: tuple[str, int] | None = None) -> str:
    """Make this machine the hub for a project, and return its id. For one already a hub, it
    only saves where it can be reached."""
    entry = board.teams().get(str(project))
    if entry:
        if entry.get("hub") != "here":
            raise TeamError("This project already has a team. See it with: athena team")
        if where:
            save_address(str(entry["id"]), where)
        return str(entry["id"])
    project_id = secrets.token_hex(12)
    place = folder(project_id)
    place.mkdir(mode=0o700, parents=True)
    write(place / "members.json", "{}\n")
    # What's on this machine's board already goes with it.
    mine = board.Board(project)
    if mine.file.is_file():
        write(place / "board.jsonl", mine.file.read_text(encoding="utf-8", errors="replace"))
    if where:
        save_address(project_id, where)
    remember(project, {"id": project_id, "hub": "here"})
    return project_id


def _edit_keys(path: Path, change) -> None:
    if path.is_symlink():
        raise TeamError(f"{path} is a link, so Athena won't change it.")
    try:
        before, mode = path.read_text(encoding="utf-8"), path.stat().st_mode & 0o777
    except FileNotFoundError:
        before, mode = "", 0o600
    after = change(before)
    if after != before:
        write(path, after, mode)


def invite(
    project_id: str,
    member: str,
    key: str | list[str],
    length: str,
    *,
    host: str,
    port: int,
    user: str,
    hostkey: str,
    owner: bool = False,
    keys: Path | None = None,
    program: str = "",
) -> team.Invite:
    """Let a member's keys ask this board until a time. A new invite for a name replaces all of
    its old keys, and a key can't belong to two members."""
    end, keys_allowed = team.until(length), team.public_keys(key)
    program = program or shutil.which("athena") or ""
    lines = [team.key_line(program, project_id, member, item, end) for item in keys_allowed]
    fingerprints = tuple(team.fingerprint_of(item) for item in keys_allowed)
    made = team.Invite(
        host, port, user, project_id, member, end, team.public_key(hostkey), fingerprints
    )
    team.invite_text(made)  # Checks all of it before anything is changed.
    with _changing(project_id) as found:
        for other, entry in found.items():
            taken = set(team.member_keys(entry)) & set(keys_allowed)
            if other != member and taken and not entry.get("removed"):
                raise TeamError(f"{other} already uses that key. Each person needs their own.")
        _edit_keys(
            keys or keys_file(),
            lambda text: team.with_lines(team.without(text, project_id, member), lines),
        )
        role = team.OWNER if owner else team.MEMBER
        found[member] = {"keys": keys_allowed, "until": team.stamp(end), "role": role}
    return made


def remove(project_id: str, member: str, keys: Path | None = None) -> list[str]:
    """End someone's access at once, and give back what they held. Returns those tasks."""
    with _changing(project_id) as found:
        if member not in found:
            raise TeamError(f"There's no member called {member}.")
        # Refused from here on, even if the keys file can't be changed.
        found[member]["removed"] = True
    here, back = hub_board(project_id), []
    for task in here.tasks().values():
        if task.state in ("claimed", "blocked") and task.who.partition(".")[0] == member:
            here.change("release", task.id, f"{member} left the team.", board.PERSON)
            back.append(task.id)
    _edit_keys(keys or keys_file(), lambda text: team.without(text, project_id, member))
    return back


def hub_board(project_id: str, project: Path | None = None) -> board.Board:
    return board.Board(project, folder(project_id) / "board.jsonl", members=True)


def heard(project_id: str) -> dict[str, float]:
    """Seconds since each member's last request."""
    now, found = time.time(), {}
    for who in members(project_id):
        try:
            found[who] = max(0.0, now - (folder(project_id) / f"heard-{who}").stat().st_mtime)
        except OSError:
            continue
    return found


def _allowed(project_id: str, member: str) -> dict:
    entry = members(project_id).get(team.name(member))
    if not entry or entry.get("removed"):
        raise TeamError("Your access to this board has ended.")
    if team.stamp(datetime.now(UTC)) >= str(entry["until"]):
        raise TeamError("Your invite has run out. Ask the board's owner for a new one.")
    return entry


def _sent(tasks: dict[str, board.Task], full: set[str]) -> list[dict]:
    """Every task. On a large board, only those asked about keep their long text."""
    whole = [asdict(task) for task in tasks.values()]
    if len(json.dumps(whole)) <= MAX_WHOLE:
        return whole
    return [
        asdict(task) if task.id in full else asdict(task) | {"detail": "", "notes": []}
        for task in tasks.values()
    ]


def answer(project_id: str, member: str, text: str) -> dict:
    """Do one request from a member, and say what came of it."""
    entry = _allowed(project_id, member)
    (folder(project_id) / f"heard-{member}").touch(mode=0o600)
    try:
        asked = json.loads(text)
        action, agent = str(asked["action"]), str(asked.get("agent", ""))
        words = {key: str(asked.get(key, "")) for key in ("request", "task", "title", "text")}
        after = tuple(str(item) for item in asked.get("after", []))[:20]
        files = tuple(str(item) for item in asked.get("files", []))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise TeamError("That isn't a request this hub understands.") from exc
    if agent and not _AGENT.fullmatch(agent):
        raise TeamError("That isn't an agent's name.")
    who = f"{member}.{agent}" if agent else member
    # The owner may change any task, as a person at the hub may. Their agents may not.
    acting = board.PERSON if entry["role"] == team.OWNER and not agent else who
    here, changed = hub_board(project_id), ""
    if action in (*CHANGES, "add", "plan") and not _REQUEST.fullmatch(words["request"]):
        raise TeamError("A change needs a request id.")
    if action == "add":
        area = str(asked.get("area", ""))
        done = here.add(words["title"], words["text"], after, who, words["request"], files, area)
        changed = done.id
    elif action == "plan":
        changed = here.plan(asked.get("rows"), who, words["request"])[0].id
    elif action in CHANGES:
        acting = who if action in ("next", "claim", "note") else acting
        changed = here.change(
            action, words["task"], words["text"], acting, words["request"], files
        ).id
    elif action not in ("list", "show"):
        raise TeamError("That isn't something the board does.")
    tasks = here.tasks()
    if action == "show":
        changed = board.find(tasks, words["task"]).id
    full = {changed, *tasks[changed].after} if changed else set()
    return {"ok": True, "changed": changed, "tasks": _sent(tasks, full), "as": who}


def _too_slow(_signal, _frame):
    raise TimeoutError


def serve_one(project_id: str, member: str) -> int:
    """Answer the one request on standard input. This is all a member's key can do."""
    if os.environ.get("SSH_ORIGINAL_COMMAND", "").strip():
        print(NO_SHELL, file=sys.stderr)
        return 1
    signal.signal(signal.SIGALRM, _too_slow)
    signal.alarm(READ_SECONDS)
    try:
        text = sys.stdin.buffer.read(MAX_REQUEST + 1)
        signal.alarm(0)
        if len(text) > MAX_REQUEST:
            raise TeamError("That request is too long.")
        said = answer(project_id, member, text.decode("utf-8", "replace"))
    except TimeoutError:
        return 1
    except (TeamError, board.BoardError) as exc:
        said = {"ok": False, "error": str(exc)}
    except OSError:
        # Without the path: a guest needn't know how this machine is laid out.
        said = {"ok": False, "error": "The hub couldn't read or write its board."}
    print(json.dumps(said, ensure_ascii=False))
    return 0


def fingerprint(key: str) -> str:
    return ssh_sign.fingerprint(team.public_key(key))
