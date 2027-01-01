"""A task board for several AI agents working on one project, so no two take the same task.

Agents use `athena agent task`, and a person sees the same board on the Agent tasks page. Nothing
runs in the background and no agent is ever started: each one asks for the next task itself. The
board is a private file of events that's only ever added to, one per project, shared by all its
Git worktrees. Stdlib only, so the fast launcher can use it.
"""

import fcntl
import hashlib
import json
import os
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from athena.contract.agent import agent_clean
from athena.core import settings

ACTIONS = ("list", "show", "add", "next", "claim", "note", "done", "block", "release")
MAX_TITLE, MAX_TEXT, MAX_TASKS, MAX_BYTES = 120, 2000, 500, 4 * 1024 * 1024
QUIET_SECONDS = 2 * 60 * 60
PERSON = "person"
_NAME = re.compile(r"[^A-Za-z0-9._-]+")
# What each agent's own tools set in the commands it runs.
_AGENTS = {
    "CLAUDECODE": "claude",
    "CODEX_THREAD_ID": "codex",
    "CODEX_SANDBOX": "codex",
    "GEMINI_CLI": "gemini",
    "CURSOR_AGENT": "cursor",
}


class BoardError(Exception):
    """Something the board won't do, in words a person or an agent can act on."""


@dataclass
class Task:
    id: str
    title: str
    detail: str
    added_by: str
    after: tuple[str, ...]
    state: str = "open"  # open, claimed, blocked or done.
    who: str = ""
    changed: int = 0
    notes: list[tuple[str, str, str]] = field(default_factory=list)  # Kind, who and text.


def known_agent() -> str:
    """Which AI agent this runs under, if its tools say so. Only ever one of the names above."""
    return next((name for key, name in _AGENTS.items() if os.environ.get(key)), "")


def caller(name: str = "") -> str:
    """Who is asking: the name they gave, the agent, or otherwise a person.

    An agent whose tools give it away can't call itself a person, who may change any task.
    """
    named = _NAME.sub("-", name or os.environ.get("ATHENA_AGENT", ""))[:40]
    return named if named and named != PERSON else known_agent() or PERSON


def project(start: Path | None = None) -> Path:
    """The project a folder is in. Every worktree of a repository gives the same one."""
    start = (start or Path.cwd()).expanduser().resolve()
    for folder in (start, *start.parents):
        git = folder / ".git"
        if git.is_dir():
            return folder
        try:
            text = git.read_text(encoding="utf-8", errors="replace") if git.is_file() else ""
        except OSError:
            continue
        _word, _colon, target = text.partition("gitdir:")
        main, worktrees, _name = str((folder / target.strip()).resolve()).rpartition("/worktrees/")
        if target and worktrees:
            return Path(main).parent if main.endswith("/.git") else Path(main)
        if target:
            return folder
    return start


def boards() -> list[Path]:
    """The projects with a board on this machine, the most recently changed first."""
    found = []
    for file in (settings.data_dir() / "boards").glob("*.jsonl"):
        try:
            with file.open(encoding="utf-8") as opened:
                first = json.loads(opened.readline(5000))
            found.append((file.stat().st_mtime_ns, Path(str(first["project"]))))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return [path for _when, path in sorted(found, reverse=True)]


class Board:
    def __init__(self, start: Path | None = None) -> None:
        self.project = project(start)
        key = hashlib.sha256(os.fsencode(self.project)).hexdigest()[:16]
        self.file = settings.data_dir() / "boards" / f"{key}.jsonl"

    def tasks(self) -> dict[str, Task]:
        try:
            with self.file.open("rb") as opened:
                text = opened.read(MAX_BYTES).decode("utf-8", "replace")
        except OSError:
            return {}
        found: dict[str, Task] = {}
        for line in text.splitlines():
            try:
                event = json.loads(line)
                _apply(found, event)
            # One damaged line never hides the rest.
            except (ValueError, KeyError, TypeError):
                continue
        return found

    def ready(self, tasks: dict[str, Task]) -> list[Task]:
        return [task for task in tasks.values() if task.state == "open" and not waits(task, tasks)]

    @contextmanager
    def _locked(self) -> Iterator[dict[str, Task]]:
        """The tasks as they are now, with every other change held off until this one is written."""
        self.file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
        with os.fdopen(os.open(self.file, flags, 0o600), "a", encoding="utf-8") as opened:
            fcntl.flock(opened, fcntl.LOCK_EX)
            if opened.tell() > MAX_BYTES - 16 * 1024:
                raise BoardError(f"The board is full. Move {self.file} away to start a new one.")
            if opened.tell() == 0:
                opened.write(json.dumps({"project": str(self.project)}) + "\n")
            self._open = opened
            yield self.tasks()

    def _write(self, tasks: dict[str, Task], event: dict) -> Task:
        event = {"ts": int(time.time()), **event}
        self._open.write(json.dumps(event, ensure_ascii=False) + "\n")
        _apply(tasks, event)
        return tasks[event["task"]]

    def add(self, title: str, detail: str = "", after: tuple[str, ...] = (), who: str = "") -> Task:
        title = agent_clean(title, MAX_TITLE).replace("\n", " ")
        if not title:
            raise BoardError("Give the task a title.")
        with self._locked() as tasks:
            if len(tasks) >= MAX_TASKS:
                raise BoardError(f"The board already has {MAX_TASKS} tasks.")
            for name in after:
                find(tasks, name)
            event = {"kind": "add", "task": f"t{len(tasks) + 1}", "title": title}
            event |= {"text": agent_clean(detail, MAX_TEXT), "after": list(after)}
            return self._write(tasks, {**event, "who": who or caller()})

    def change(self, kind: str, name: str = "", text: str = "", who: str = "") -> Task:
        """Claim, note, block, release or finish a task. `next` claims the first that's ready.

        Only whoever holds a task, or a person, may finish it, block it or give it up. Anyone may
        leave a note.
        """
        who, text = who or caller(), agent_clean(text, MAX_TEXT)
        with self._locked() as tasks:
            if kind == "next":
                ready = self.ready(tasks)
                if not ready:
                    raise BoardError("No task is ready. See what's left: athena agent task list")
                kind, name = "claim", ready[0].id
            task = find(tasks, name)
            if kind == "claim":
                if task.state == "claimed":
                    raise BoardError(f"{name} is already claimed by {task.who}.")
                if missing := waits(task, tasks):
                    raise BoardError(f"{name} waits for {', '.join(missing)}.")
            if task.state == "done" and kind != "note":
                raise BoardError(f"{name} is already done.")
            if kind != "note" and who not in (PERSON, task.who):
                if task.who:
                    raise BoardError(
                        f"{name} is {task.who}'s. Only {task.who} or a person can change it. "
                        "You can leave a note."
                    )
                if kind != "claim":
                    raise BoardError(f"Claim {name} first: athena agent task claim {name}")
            if kind in ("note", "block") and not text:
                raise BoardError("Say what to write down.")
            return self._write(tasks, {"kind": kind, "task": name, "who": who, "text": text})


def find(tasks: dict[str, Task], name: str) -> Task:
    if name not in tasks:
        raise BoardError(f"There's no task {agent_clean(name, 20) or 'without an id'}.")
    return tasks[name]


def waits(task: Task, tasks: dict[str, Task]) -> list[str]:
    """The unfinished tasks this one comes after."""
    return [name for name in task.after if name in tasks and tasks[name].state != "done"]


def is_quiet(task: Task, now: float | None = None) -> bool:
    """Claimed a while ago with no word since, so its agent may have stopped."""
    return task.state == "claimed" and (now or time.time()) - task.changed > QUIET_SECONDS


def status(task: Task, tasks: dict[str, Task]) -> str:
    """Its state in a few words."""
    if task.state == "open":
        missing = waits(task, tasks)
        return f"waits for {', '.join(missing)}" if missing else "ready"
    words = {"claimed": "claimed by", "blocked": "blocked, says", "done": "done by"}[task.state]
    return f"{words} {task.who}" + (", quiet for hours" if is_quiet(task) else "")


def as_line(task: Task, tasks: dict[str, Task]) -> str:
    return f"{task.id} {status(task, tasks)}, added by {task.added_by}: {task.title}"


def as_text(task: Task, tasks: dict[str, Task]) -> str:
    """Everything about a task, with what the tasks before it handed over."""
    lines = [f"{task.id}: {task.title}", f"{status(task, tasks)}, added by {task.added_by}"]
    lines += [f"Detail ({task.added_by}): {task.detail}"] if task.detail else []
    for name in task.after:
        before = tasks.get(name)
        results = [note for note in before.notes if note[0] == "done"] if before else []
        lines += [f"From {name} ({who}): {text}" for _kind, who, text in results if text]
    lines += [f"{kind} ({who}): {text}" for kind, who, text in task.notes if text]
    return "\n".join(lines)


def as_data(lines: list[str]) -> str:
    """Lines of other agents' words, for an agent: marked as data, and none at the left edge.

    So nothing written in a task can pass for a line of Athena's own.
    """
    rows = ["- " + line.replace("\n", "\n  ") for line in lines]
    return "\n".join(["data (untrusted):", *rows]) + "\n"


def prompt(task: Task) -> str:
    """What to tell an agent, for a person to copy. Athena never starts one itself."""
    return (
        f"Work on task {task.id} from Athena's board. First run: athena agent task claim {task.id} "
        f"--format agent. When it's finished, run: athena agent task done {task.id} "
        '"what you did and what the next agent needs to know"'
    )


def _apply(tasks: dict[str, Task], event: dict) -> None:
    """Add one event. Text is cleaned again here, since the file could have been edited."""
    kind, name, when = event["kind"], str(event["task"]), int(event["ts"])
    who = _NAME.sub("-", str(event.get("who", "")))[:40] or PERSON
    text = agent_clean(str(event.get("text", "")), MAX_TEXT)
    if kind == "add":
        title = agent_clean(str(event["title"]), MAX_TITLE).replace("\n", " ")
        if name == f"t{len(tasks) + 1}":
            after = tuple(str(item) for item in event.get("after", []) if str(item) in tasks)
            tasks[name] = Task(name, title, text, who, after, changed=when)
        return
    task = tasks[name]
    states = {"claim": "claimed", "done": "done", "block": "blocked", "release": "open"}
    if kind not in (*states, "note"):
        return
    task.state, task.changed = states.get(kind, task.state), when
    if kind != "note":
        task.who = "" if kind == "release" else who
    task.notes.append((kind, who, text))
