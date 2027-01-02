"""A team's board kept in the project's GitHub repository, on a branch of its own: `athena-board`.

There's no hub. A change is one short run of Git: fetch the branch into a private bare copy under
the data folder, replay its events, check the change with the board's own rules, add one event as
a commit on top, and push it without force. A push refused because someone else moved the board
first starts again from a fresh fetch. A push whose answer was lost is checked against the remote
before it's called a success or a failure. Nothing here touches the person's checkout.
"""

import fcntl
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from athena.contract.agent import agent_clean
from athena.core import board, git_sync, settings
from athena.domains.fleet import team
from athena.tools.team import hub, remote

BRANCH = "athena-board"
REF = f"refs/heads/{BRANCH}"
FILE = "board.jsonl"
# A change that keeps losing to others is tried again, with a random wait between, so the ones
# that collided don't collide again. These are this file's own limits, not a standard's: each try
# is one fetch and one push, so 30 tries take well under a minute even when the wait is longest.
ATTEMPTS = 30
BACKOFF = (0.05, 0.5)
FETCH_SECONDS, PUSH_SECONDS = 30, 30
# Words Git prints when the remote had moved on. Such a push was refused, and never landed. The
# last two come from two pushes reaching the same branch at once: the remote's lock says so.
RACE = ("non-fast-forward", "fetch first", "stale info", "cannot lock ref", "but expected")
MAX_WAITING = 200
MESSAGE = "Board change"
AUTHOR = {
    "GIT_AUTHOR_NAME": "athena",
    "GIT_AUTHOR_EMAIL": "athena@invalid",
    "GIT_COMMITTER_NAME": "athena",
    "GIT_COMMITTER_EMAIL": "athena@invalid",
}
_ID = re.compile(r"[0-9a-f]{32}")
_SCP = re.compile(r"(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+:\S+")
BUSY = (
    "Other people kept changing the board at the same time, so this change wasn't made. "
    "Nothing was changed. Try again."
)
FULL = "The board is full. Start a new one in another repository."
EXISTS = "This repository already has a board. Join it instead: athena team join --github"
START_WARNING = (
    "This keeps the task board in a branch called athena-board of {where}, with no hub. "
    "Anyone with write access to that repository can edit the board, or use another name on it. "
    "If the repository is public, or Athena can't tell whether it is, anyone can read the board. "
    "Don't write secrets in tasks."
)
JOIN_WARNING = (
    "This lets Athena read and change the task board in branch athena-board of {where}, for the "
    "tasks of {name}. Anyone with write access to that repository can edit the board, or use "
    "another name on it. If the repository is public, or Athena can't tell whether it is, anyone "
    "can read the board."
)


class NoBoard(board.BoardError):
    """The repository has no board branch yet."""


class Unconfirmed(remote.Unreachable):
    """A change was sent, but GitHub couldn't be read to see whether it landed."""


def _shape(url: str) -> str:
    """'https', 'ssh' or 'local' by the address's form alone. Anything else is refused."""
    try:
        git_sync.validate_remote_url(url)
    except git_sync.UnsafeRemote as exc:
        raise team.TeamError(str(exc)) from None
    if url.startswith("https://"):
        if "@" in urlsplit(url).netloc:
            raise team.TeamError(
                "Take the user and password out of the address. Git's own sign-in is used instead."
            )
        return "https"
    if url.startswith("ssh://"):
        return "ssh"
    if "://" in url:
        raise team.TeamError("Only https, ssh, or a bare Git repository here can be used.")
    if _SCP.fullmatch(url):
        return "ssh"
    if url.startswith("/"):
        return "local"
    raise team.TeamError(
        "The board's address must be https, ssh, or the full path of a bare Git repository here."
    )


def remote_kind(url: str) -> str:
    """The kind of address, and for a local one, that it's a bare repository that exists now."""
    kind = _shape(url)
    if kind == "local" and not git_sync.is_local_bare_repo(url):
        raise team.TeamError("The board's folder isn't a bare Git repository.")
    return kind


def where(url: str) -> str:
    """The host a board's address names, for a person to read. Never its path, user or password."""
    if _shape(url) == "local":
        return "this machine"
    if "://" in url:
        return urlsplit(url).hostname or "its host"
    return url.split(":", 1)[0].rsplit("@", 1)[-1]


def origin(project: Path) -> str:
    """The project's origin address, checked. Read only: the checkout is never written."""
    done = git_sync.run_git(project, ["config", "--get", "remote.origin.url"])
    url = done.stdout.strip() if done.returncode == 0 else ""
    if not url:
        raise team.TeamError(
            "This project has no origin. The board is kept in its GitHub repository, so add one "
            "first, then run this again."
        )
    remote_kind(url)
    return url


def board_id(url: str) -> str:
    """Names this board's local files. The same address always gives the same board."""
    return hashlib.sha256(f"{BRANCH}\n{url}".encode()).hexdigest()[:24]


def _entry(url: str, name: str) -> dict:
    """This project's line in the settings. Without a name, a random one is made, so nothing about
    the person reaches a board that may be public."""
    name = team.name(name) if name else f"m{secrets.token_hex(3)}"
    return {"id": board_id(url), "hub": "github", "remote": url, "name": name}


def _copy(key: str) -> Path:
    return settings.data_dir() / "team-github" / f"{key}.git"


def _state(key: str, name: str) -> Path:
    return settings.state_dir() / "team" / f"{key}.{name}"


def _reason(text: str, url: str = "") -> str:
    """The first line Git printed, cleaned, with the address left out."""
    for line in text.splitlines():
        if line.strip():
            words = line.strip().replace(url, "the repository") if url else line.strip()
            return agent_clean(words, 160)
    return "no reason given"


def _want(place: Path, args: list[str], what: str, env: dict | None = None) -> str:
    done = git_sync.run_git(place, args, env=env)
    if done.returncode != 0:
        raise board.BoardError(f"Couldn't {what} on this machine: {_reason(done.stderr)}")
    return done.stdout.strip()


@contextmanager
def _lock(path: Path) -> Iterator[None]:
    """Hold off every other change on this machine that uses the same file."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT, 0o600), "w") as opened:
        fcntl.flock(opened, fcntl.LOCK_EX)
        yield


@contextmanager
def _hold(place: Path) -> Iterator[None]:
    """Hold off other changes on this machine, and make sure the private copy exists."""
    with _lock(place.with_suffix(".lock")):
        if not git_sync.is_local_bare_repo(place):
            # An empty template, so nothing from the person's Git setup gets copied in.
            args = ["init", "--bare", "--quiet", "--template=", str(place)]
            _want(place.parent, args, "make the private copy of the board")
        yield


def _rows(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []


def _load(path: Path) -> set[str]:
    """The ids of the changes this machine made to the board, and saw land."""
    try:
        return {word for word in path.read_text(encoding="utf-8").split() if _ID.fullmatch(word)}
    except (OSError, ValueError):
        return set()


def _save(path: Path, text: str) -> None:
    """Keep what GitHub last had, for the Agent tasks page. Only written when it changed."""
    try:
        if path.read_text(encoding="utf-8") == text:
            return
    except (OSError, ValueError):
        pass
    hub.write(path, text)


def _read_file(place: Path, head: str) -> str:
    size = git_sync.said(place, "cat-file", "-s", f"{head}:{FILE}")
    if size is None:
        return ""  # The branch has no board file yet.
    if not size.isdigit() or int(size) > board.MAX_BYTES:
        raise board.BoardError("The board on GitHub is too big to read here.")
    done = git_sync.run_git(place, ["cat-file", "blob", f"{head}:{FILE}"])
    if done.returncode != 0:
        raise remote.Unreachable("Couldn't read the board on GitHub. Nothing was changed.")
    return done.stdout


def _unreadable(place: Path, url: str, stderr: str) -> Exception:
    """Why the board couldn't be fetched: it isn't there, or GitHub can't be reached."""
    listed = git_sync.run_git(
        place, ["ls-remote", "--heads", url, REF], allow_file_protocol=True, timeout=FETCH_SECONDS
    )
    if listed.returncode == 0 and not listed.stdout.strip():
        return NoBoard("There's no board on GitHub yet. Whoever keeps it runs: athena team start")
    return remote.Unreachable(
        "Couldn't read the board on GitHub, so nothing was changed. Check the network and this "
        f"repository's access, then try again. ({_reason(stderr, url)})"
    )


def _with_events(text: str, events: list[dict]) -> str:
    base = text if not text or text.endswith("\n") else text + "\n"
    return base + "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in events)


def _commit(place: Path, text: str, parent: str | None) -> str:
    """The board as one commit, made in the private copy: a blob, a tree with only the board file,
    and a commit on the parent. Nothing is pushed or checked out here."""
    token = secrets.token_hex(8)
    scratch, index = place / f"write-{token}", place / f"index-{token}"
    try:
        hub.write(scratch, text)
        blob = _want(place, ["hash-object", "-w", "--no-filters", str(scratch)], "save the board")
        env = {"GIT_INDEX_FILE": str(index)}
        cached = ["update-index", "--add", "--cacheinfo", f"100644,{blob},{FILE}"]
        _want(place, cached, "index the board", env)
        tree = _want(place, ["write-tree"], "index the board", env)
        parents = ["-p", parent] if parent else []
        args = ["-c", "commit.gpgsign=false", "commit-tree", tree, *parents, "-m", MESSAGE]
        return _want(place, args, "commit the change", AUTHOR)
    finally:
        scratch.unlink(missing_ok=True)
        index.unlink(missing_ok=True)


class GitHubBoard(board.Board):
    """The board, read and changed through GitHub. Every call fetches first."""

    shared = True

    def __init__(self, project: Path, entry: dict) -> None:
        self.url = str(entry.get("remote", ""))
        _shape(self.url)  # Checked again, in case the settings file was edited.
        key = board_id(self.url)
        super().__init__(project, file=_state(key, "board.jsonl"), members=True)
        self.entry = entry
        self.folder = _copy(key)
        self.waiting = _state(key, "notes.jsonl")
        self.made_file = _state(key, "made")
        self._head, self._text = "", ""
        self._pending: list[dict] = []
        self._latest: dict[str, board.Task] = {}

    # Reading

    def _fetch(self) -> dict[str, board.Task]:
        """Make the private copy match GitHub's board, and read it. Raises what's wrong."""
        place = self.folder
        args = ["fetch", "--no-tags", "--quiet", self.url, f"+{REF}:{REF}"]
        got = git_sync.run_git(place, args, allow_file_protocol=True, timeout=FETCH_SECONDS)
        if got.returncode != 0:
            raise _unreadable(place, self.url, got.stderr)
        head = git_sync.said(place, "rev-parse", "--verify", "-q", f"{REF}^{{commit}}") or ""
        if not head:
            raise remote.Unreachable("Couldn't read the board on GitHub. Nothing was changed.")
        text = _read_file(place, head)
        self._head, self._text = head, text
        tasks, self._answered = board.replay(text)
        self._latest = tasks
        _save(self.file, text)
        return tasks

    def tasks(self) -> dict[str, board.Task]:
        with _hold(self.folder):
            return self._fetch()

    def known(self) -> dict[str, board.Task]:
        """What GitHub last had, without asking it again."""
        try:
            return board.replay(self.file.read_text(encoding="utf-8"))[0]
        except (OSError, ValueError):
            return {}

    def latest(self) -> dict[str, board.Task]:
        return self._latest or self.known()

    def _signed(self, who: str, kind: str = "") -> str:
        """The name a change is written under: this copy's own, then the agent's. Without the
        first part, two people's agents would both be "claude", and could end each other's work.
        A person is left as one where that lets them change any task, as on their own board."""
        who, name = who or board.caller(), str(self.entry["name"])
        if who == board.PERSON:
            return who if kind in ("done", "block", "release") else name
        return who if who.partition(".")[0] == name else f"{name}.{who.replace('.', '-')[:19]}"

    def planned_here(self, task: board.Task) -> bool:
        """Whether this machine made the change that added the task. Only this machine's own
        record counts: a name written on the board proves nothing here."""
        return bool(task.origin) and task.origin in _load(self.made_file)

    def count_waiting(self) -> int:
        return len(_rows(self.waiting))

    # Changing

    @contextmanager
    def _locked(self) -> Iterator[dict[str, board.Task]]:
        """What the board's own change rules see: the state just fetched, inside `_run`."""
        tasks, self._answered = board.replay(self._text)
        yield tasks

    def _write_all(self, tasks: dict[str, board.Task], events: list[dict]) -> list[board.Task]:
        # Each change gets its own random id, kept with the event. A retry with the same request
        # id finds the change already there, and does nothing twice.
        stamped = [
            {"ts": int(time.time()), "id": secrets.token_hex(16), **event} for event in events
        ]
        self._pending.extend(stamped)
        for event in stamped:
            board.apply(tasks, event)
        return [tasks[event["task"]] for event in stamped]

    def change(
        self,
        kind: str,
        name: str = "",
        text: str = "",
        who: str = "",
        request: str = "",
        files: tuple[str, ...] = (),
    ) -> board.Task:
        who, request = self._signed(who, kind), request or secrets.token_hex(16)
        try:
            return self._run(
                lambda: board.Board.change(self, kind, name, text, who, request, files)
            )
        except remote.Unreachable as exc:
            if kind != "note" or not text.strip():
                raise
            # A note is safe to send again: its request id makes a second send do nothing.
            asked = {"action": kind, "task": name, "text": text, "who": who, "request": request}
            self._keep(asked | {"files": list(files)})
            raise board.Queued(
                "GitHub didn't answer. Your note is kept here, and goes with your next change."
            ) from exc

    def plan(self, rows, who: str = "", request: str = "") -> list[board.Task]:
        who, request = self._signed(who), request or secrets.token_hex(16)
        return self._run(lambda: board.Board.plan(self, rows, who, request))

    def _run[T](self, op: Callable[[], T], waiting: bool = True) -> T:
        """Fetch, check and write one change, and push it. A push refused because someone else got
        there first starts again from a fresh fetch, so the rules are checked on what's current."""
        if waiting:
            self._send_waiting()
        for _attempt in range(ATTEMPTS):
            with _hold(self.folder):
                self._fetch()
                self._pending = []
                result = op()
                if not self._pending:
                    return result  # Nothing to write, e.g. a change that was already made.
                text = _with_events(self._text, self._pending)
                if len(text.encode()) > board.MAX_BYTES:
                    raise board.BoardError(FULL)
                ids = [event["id"] for event in self._pending]
                if self._publish(text, self._head, ids) == "ok":
                    return result
            time.sleep(random.uniform(*BACKOFF))
        raise board.BoardError(BUSY)

    def _publish(self, text: str, parent: str | None, ids: list[str]) -> str:
        """Push `text` as one commit on `parent`. "ok" only once it's on GitHub, checked if the
        answer was lost. "refused" if someone else moved the board first."""
        commit = _commit(self.folder, text, parent)
        verdict, why = self._push(commit)
        if verdict == "unsure":
            if not self._landed(commit):
                raise board.BoardError(f"GitHub didn't take the change ({why}). Nothing changed.")
            verdict = "ok"
        if verdict == "refused":
            return "refused"
        self._remember(ids)
        self._head, self._text = commit, text
        self._latest = board.replay(text)[0]
        _save(self.file, text)
        return "ok"

    def _push(self, commit: str) -> tuple[str, str]:
        """ "ok", "refused" (the remote moved on), or "unsure": the answer was lost or unclear."""
        args = ["push", "--porcelain", self.url, f"{commit}:{REF}"]
        done = git_sync.run_git(self.folder, args, allow_file_protocol=True, timeout=PUSH_SECONDS)
        if done.returncode == 0:
            return "ok", ""
        words = done.stdout + done.stderr
        if any(race in words for race in RACE):
            return "refused", ""
        return "unsure", _reason(done.stderr or done.stdout, self.url)

    def _landed(self, commit: str) -> bool:
        """Whether a commit is on GitHub's board now. Raises Unconfirmed if that can't be read."""
        try:
            self._fetch()
        except NoBoard:
            return False
        except remote.Unreachable as exc:
            raise Unconfirmed(
                "The change was sent, but GitHub couldn't be read to check it. Once the network is "
                "back, run: athena agent task list. If the change is there, it went through."
            ) from exc
        args = ["merge-base", "--is-ancestor", commit, REF]
        return git_sync.run_git(self.folder, args).returncode == 0

    def _remember(self, ids: list[str]) -> None:
        """Keep the ids of changes this machine made, for the crew rule. Only ever added to."""
        if not ids:
            return
        self.made_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
        with os.fdopen(os.open(self.made_file, flags, 0o600), "a", encoding="utf-8") as opened:
            opened.writelines(f"{event_id}\n" for event_id in ids)

    # Notes that wait for GitHub

    def _keep(self, asked: dict) -> None:
        with _lock(self.waiting.with_suffix(".lock")):
            rows = _rows(self.waiting)
            if len(rows) >= MAX_WAITING:
                raise board.BoardError(f"{MAX_WAITING} notes are already waiting for GitHub.")
            hub.write(self.waiting, "".join(row + "\n" for row in [*rows, json.dumps(asked)]))

    def _send_waiting(self) -> None:
        """Send the notes kept while GitHub was away, in order, before anything else."""
        if not self.waiting.exists():
            return
        with _lock(self.waiting.with_suffix(".lock")):
            rows, refused = _rows(self.waiting), []
            while rows:
                try:
                    self._once(json.loads(rows[0]))
                except remote.Unreachable:
                    raise
                except (board.BoardError, ValueError, KeyError, TypeError) as exc:
                    why = agent_clean(str(exc), 300)
                    refused.append(json.dumps({"note": rows[0], "why": why}))
                rows.pop(0)
                hub.write(self.waiting, "".join(row + "\n" for row in rows))
        if refused:
            kept = self.waiting.with_suffix(".refused.jsonl")
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            with os.fdopen(os.open(kept, flags, 0o600), "a", encoding="utf-8") as out:
                out.writelines(row + "\n" for row in refused)
            raise board.BoardError(f"GitHub refused {len(refused)} waiting notes. See {kept}.")

    def _once(self, asked: dict) -> None:
        kind, name = str(asked["action"]), str(asked.get("task", ""))
        text, who = str(asked.get("text", "")), str(asked["who"])
        request = str(asked["request"])
        files = tuple(str(item) for item in asked.get("files", []))
        self._run(
            lambda: board.Board.change(self, kind, name, text, who, request, files),
            waiting=False,
        )


def create(project: Path, url: str, name: str = "") -> dict:
    """Make the board: an empty branch of its own, with no history shared with the project's."""
    entry = _entry(url, name)
    mine = GitHubBoard(project, entry)
    with _hold(mine.folder):
        listed = git_sync.run_git(
            mine.folder, ["ls-remote", "--heads", url, REF], allow_file_protocol=True
        )
        if listed.returncode != 0:
            raise remote.Unreachable("Couldn't reach GitHub, so no board was made. Try again.")
        if listed.stdout.strip() or mine._publish("", None, []) == "refused":
            raise team.TeamError(EXISTS)
    hub.remember(project, entry)
    return entry


def join(project: Path, url: str, name: str = "") -> dict[str, board.Task]:
    """Use the board a repository already has, and read it once."""
    entry = _entry(url, name)
    tasks = GitHubBoard(project, entry).tasks()
    hub.remember(project, entry)
    return tasks


def forget(project: Path, entry: dict) -> int:
    """Drop this machine's copy of the board. Notes not yet sent are kept, and counted."""
    mine = GitHubBoard(project, entry)
    waiting = mine.count_waiting()
    shutil.rmtree(mine.folder, ignore_errors=True)
    mine.file.unlink(missing_ok=True)
    return waiting
