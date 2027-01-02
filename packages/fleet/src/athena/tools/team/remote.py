"""A team's board as its members see it: each look or change is one short SSH request to the hub.

What the hub says is other people's text, so it's checked and cleaned here like a file's. If the
hub can't be reached, nothing is claimed: notes wait on this machine, and everything else says no.
"""

import fcntl
import json
import os
import re
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from athena.contract.agent import agent_clean
from athena.core import board, parts, settings
from athena.core.board import BoardError, Task
from athena.domains.fleet import team
from athena.tools.team import hub

_TASK = re.compile(r"t[0-9]{1,4}")
_WHO = re.compile(r"[A-Za-z0-9._-]{0,60}")
STATES = ("open", "claimed", "blocked", "done")
MAX_WAITING = 200


class Unreachable(BoardError):
    """The hub didn't answer, so nobody knows whether it's up."""


def key_file() -> Path:
    return settings.config_dir() / "team" / "id_ed25519"


def hosts_file(project_id: str) -> Path:
    return settings.config_dir() / "team" / f"{team.project(project_id)}.known_hosts"


def destination(entry: dict) -> list[str]:
    options = {
        "IdentitiesOnly": "yes",
        "PreferredAuthentications": "publickey",
        "UserKnownHostsFile": str(hosts_file(entry["id"])),
        "GlobalKnownHostsFile": "/dev/null",
        "HostKeyAlgorithms": "ssh-ed25519",
    }
    if not entry.get("via_agent"):
        options["IdentityAgent"] = "none"
    flags = [word for name, value in options.items() for word in ("-o", f"{name}={value}")]
    where = ("-p", str(int(entry["port"])), "-l", str(entry["user"]))
    # The one key chosen when joining. Only the agent is asked, for this connection, when it holds
    # that key and it's the only place it is.
    key = str(entry.get("key") or key_file())
    return [*flags, "-i", key, *where, "--", str(entry["host"])]


def ask(entry: dict, text: str, command: str = "") -> tuple[int | None, str, str]:
    return parts.provider("team_ssh").exchange(destination(entry), command, text)


def _why(code: int | None, errors: str) -> BoardError:
    low = errors.casefold()
    if "host key" in low or "host identification" in low:
        return BoardError(
            "The hub's key isn't the one in your invite, so Athena didn't connect. Ask the owner."
        )
    if "permission denied" in low:
        return BoardError("The hub refused your key. Your invite may have ended. Ask the owner.")
    if code == 255 or code is None:
        return Unreachable("The hub didn't answer. Finish what you hold, and try again later.")
    return BoardError("The hub answered with something that isn't a board.")


def _task(data: dict) -> Task:
    """A task as the hub sent it, or an error. Its text is cleaned, as it's other people's."""
    if not _TASK.fullmatch(str(data["id"])) or data["state"] not in STATES:
        raise ValueError("not a task")
    people = (str(data["who"]), str(data["added_by"]))
    notes = [tuple(str(part) for part in note) for note in data["notes"]][:1000]
    if not all(_WHO.fullmatch(who) for who in (*people, *(note[1] for note in notes))):
        raise ValueError("not a name")
    return Task(
        data["id"],
        agent_clean(str(data["title"]), board.MAX_TITLE).replace("\n", " "),
        agent_clean(str(data["detail"]), board.MAX_TEXT),
        people[1],
        tuple(str(name) for name in data["after"] if _TASK.fullmatch(str(name))),
        data["state"],
        people[0],
        int(data["changed"]),
        [
            (kind, who, agent_clean(text, board.MAX_TEXT))
            for kind, who, text in notes
            if kind in ("claim", "note", "done", "block", "release")
        ],
        board.clean_files(data.get("files", [])),
        str(data.get("area", ""))[:40] if _WHO.fullmatch(str(data.get("area", ""))[:40]) else "",
    )


class TeamBoard(board.Board):
    shared = True

    def __init__(self, project: Path, entry: dict) -> None:
        self.project, self.entry = project, entry
        place = settings.state_dir() / "team"
        name = team.project(str(entry.get("id")))
        self.file = place / f"{name}.json"  # What the hub last said, for the Agent tasks page.
        self.waiting = place / f"{name}.notes.jsonl"
        self._latest: dict[str, Task] = {}
        self.changed = ""

    def _request(self, asked: dict) -> dict[str, Task]:
        code, output, errors = ask(self.entry, json.dumps(asked))
        # A lost answer may still have been done. Asking again with the same id changes nothing.
        if code is None or (code and "connection" in errors.casefold() and "refused" not in errors):
            code, output, errors = ask(self.entry, json.dumps(asked))
        if code != 0:
            raise _why(code, errors)
        try:
            said = json.loads(output)
            if said["ok"] is not True:
                raise BoardError(agent_clean(str(said["error"]), 300))
            tasks = {task.id: task for task in map(_task, said["tasks"][: board.MAX_TASKS])}
            self.changed = str(said["changed"])
            if self.changed and self.changed not in tasks:
                raise ValueError("not a task")
            # An older hub leaves these out without a word, and then nobody is warned of a clash.
            kept = all("files" in task for task in said["tasks"])
            if (asked.get("files") or asked.get("area")) and not kept:
                raise BoardError(
                    "That's done, but the hub's Athena is older and dropped the files and area. "
                    "Ask the owner to run: athena update"
                )
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            raise BoardError("The hub answered with something that isn't a board.") from exc
        hub.write(self.file, json.dumps(said["tasks"]))
        self._latest = tasks
        return tasks

    def latest(self) -> dict[str, Task]:
        return self._latest

    def _send(self, action: str, **words) -> dict[str, Task]:
        """Send what's waiting first, in order, so a note never arrives after what it's about."""
        self._deliver()
        return self._request({"action": action, "agent": board.known_agent(), **words})

    @contextmanager
    def _notes(self) -> Iterator[None]:
        """Hold off other agents here, so none adds a note while the file is being replaced."""
        self.waiting.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = os.open(self.waiting.with_suffix(".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(lock, "w") as opened:
            fcntl.flock(opened, fcntl.LOCK_EX)
            yield

    def _deliver(self) -> None:
        if self.waiting.exists():
            with self._notes():
                self._deliver_all()

    def _deliver_all(self) -> None:
        try:
            rows = self.waiting.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return
        refused = []
        while rows:
            try:
                self._request(json.loads(rows[0]))
            except Unreachable:
                raise
            except (BoardError, ValueError) as exc:
                refused.append(json.dumps({"note": rows[0], "why": str(exc)}))
            rows.pop(0)
            hub.write(self.waiting, "".join(row + "\n" for row in rows))
        self.waiting.unlink(missing_ok=True)
        if refused:
            kept = self.waiting.with_suffix(".refused.jsonl")
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            with os.fdopen(os.open(kept, flags, 0o600), "a") as out:
                out.writelines(row + "\n" for row in refused)
            raise BoardError(f"The hub refused {len(refused)} waiting notes. They're in {kept}.")

    def known(self) -> dict[str, Task]:
        try:
            said = json.loads(self.file.read_text(encoding="utf-8"))
            return {task.id: task for task in map(_task, said)}
        except (OSError, ValueError, KeyError, TypeError):
            return {}

    def tasks(self) -> dict[str, Task]:
        return self._send("list")

    def show(self, name: str) -> dict[str, Task]:
        return self._send("show", task=name)

    def _agent(self, who: str) -> str:
        """Which of a member's agents is asking, so two of them can be told apart. The hub adds
        the member's own name, and an agent never passes for the person."""
        known = board.known_agent()
        name = re.sub(r"[^a-z0-9-]+", "-", who.lower())[:20].strip("-")
        return name if name not in ("", board.PERSON, self.entry.get("name")) else known

    def add(self, title, detail="", after=(), who="", request="", files=(), area="") -> Task:
        request = request or secrets.token_hex(16)
        words = {"title": title, "text": detail, "after": list(after), "request": request}
        words |= {"agent": self._agent(who)}
        words |= {"files": list(files)} if files else {}
        words |= {"area": area} if area else {}
        return self._send("add", **words)[self.changed]

    def plan(self, rows, who="", request="") -> list[Task]:
        rows = [{key: value for key, value in row.items() if value}
                for row in board.checked_plan(rows)]  # fmt: skip
        words = {"agent": self._agent(who), "request": request or secrets.token_hex(16)}
        tasks = self._send("plan", rows=rows, **words)
        start = int(self.changed[1:])
        return [tasks[f"t{start + number}"] for number in range(len(rows))]

    def change(self, kind, name="", text="", who="", request="", files=()) -> Task:
        request = request or secrets.token_hex(16)
        words = {"task": name, "text": text, "request": request, "agent": self._agent(who)}
        words |= {"files": list(files)} if files else {}
        try:
            return self._send(kind, **words)[self.changed]
        except Unreachable as exc:
            if kind != "note" or not text.strip():
                raise
            self._keep({"action": kind, **words})
            raise board.Queued(
                "The hub didn't answer. Your note is kept here, and goes with your next request."
            ) from exc

    def _keep(self, asked: dict) -> None:
        with self._notes():
            self._add_waiting(asked)

    def _add_waiting(self, asked: dict) -> None:
        try:
            rows = self.waiting.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            rows = []
        if len(rows) >= MAX_WAITING:
            raise BoardError(f"{MAX_WAITING} notes are already waiting for the hub.")
        hub.write(self.waiting, "".join(row + "\n" for row in [*rows, json.dumps(asked)]))

    def count_waiting(self) -> int:
        try:
            return len(self.waiting.read_text(encoding="utf-8").splitlines())
        except OSError:
            return 0


def open_board(project: Path, entry: dict) -> board.Board:
    try:
        if entry.get("hub") == "here":
            return hub.hub_board(str(entry.get("id")), project)
        if entry.get("hub") == "github":
            # Imported here: the GitHub board uses this module's errors.
            from athena.tools.team import github

            return github.GitHubBoard(project, entry)
        return TeamBoard(project, entry)
    except team.TeamError as exc:
        raise BoardError(str(exc)) from exc


@dataclass(frozen=True)
class Key:
    """The key to join with: a private key's file, or a public file the agent holds the key for."""

    path: str
    agent: bool = False


MAX_PUBLIC_FILES = 200
MAX_PUBLIC_BYTES = 8 * 1024
NO_MATCH = (
    "None of this machine's SSH keys is one the owner invited. Run: athena team key, send the "
    "public_key line it prints to the owner, and ask them for a new invite."
)


def _public_files() -> list[Path]:
    """The .pub files in ~/.ssh. Only those are looked at, and only their public half is read."""
    try:
        return sorted(Path.home().joinpath(".ssh").glob("*.pub"))[:MAX_PUBLIC_FILES]
    except OSError:
        return []


def _fingerprint_in(path: Path) -> str:
    try:
        with path.open("rb") as opened:
            head = opened.read(MAX_PUBLIC_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""
    return team.fingerprint_of(head)


def _agent_fingerprints() -> set[str]:
    """The fingerprints of the keys the SSH agent holds. Only public keys are asked for, by the
    Fleet part's SSH code, which is the one place that starts ssh."""
    provider = parts.provider("team_ssh")
    if provider is None:
        return set()
    return {team.fingerprint_of(line) for line in provider.agent_keys()} - {""}


def choose_key(invite: team.Invite) -> Key:
    """The key to join with. An old invite, with no fingerprints, uses Athena's own key as before.
    Otherwise: Athena's key if the invite allows it, then a ~/.ssh key with its private half here,
    then a ~/.ssh public key whose key the agent holds. Private keys are never read, only named."""
    own = key_file()
    if not invite.fingerprints:
        return Key(str(own))
    allowed = set(invite.fingerprints)
    if own.is_file() and _fingerprint_in(own.with_name("id_ed25519.pub")) in allowed:
        return Key(str(own))
    matches = [path for path in _public_files() if _fingerprint_in(path) in allowed]
    for path in matches:
        if path.with_name(path.stem).is_file():
            return Key(str(path.with_name(path.stem)))
    held = _agent_fingerprints() if matches else set()
    for path in matches:
        if _fingerprint_in(path) in held:
            return Key(str(path), agent=True)
    raise team.TeamError(NO_MATCH)


def join(project: Path, invite: team.Invite, key: Key | None = None) -> dict[str, Task]:
    """Pin the hub's key, make sure it gives no shell, and read the board once."""
    chosen = key or choose_key(invite)
    entry = {
        "id": invite.project,
        "hub": "ssh",
        "host": invite.host,
        "port": invite.port,
        "user": invite.user,
        "name": invite.name,
        "until": team.stamp(invite.until),
        "key": chosen.path,
        "via_agent": chosen.agent,
    }
    known = invite.host if invite.port == 22 else f"[{invite.host}]:{invite.port}"
    hub.write(hosts_file(invite.project), f"{known} {invite.hostkey}\n")
    word = f"shell-{secrets.token_hex(8)}"
    code, output, errors = ask(entry, "", f"echo {word}")
    if word in output or code == 0:
        raise BoardError(
            "The hub gave you a shell, so your key isn't limited to the board. Nothing was "
            "joined. Tell the owner: Tailscale SSH may be answering on this port."
        )
    if hub.NO_SHELL not in errors:
        raise _why(code, errors)
    tasks = TeamBoard(project, entry).tasks()
    hub.remember(project, entry)
    return tasks
