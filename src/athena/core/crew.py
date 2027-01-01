"""Starting AI agents on the board's tasks, within limits a person set.

It's off until a person turns it on for a project, and that runs out. `run` stays in front: it
starts an agent for each ready task, waits, and ends when nothing is left, so nothing is a daemon.
Every agent works in its own Git worktree, with a fixed list of tools, a time limit and a spending
limit, and can't start agents itself. What it changed is committed to a branch for someone to read.
Nothing is ever merged into yours.

These limits hold for what Athena starts. An agent with a free shell of its own could start others
without Athena, so they aren't a wall against one that means harm.
"""

import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path

from athena.contract.agent import agent_clean
from athena.core import board, git_sync, loop_guard, settings
from athena.core.board import BoardError, Task

INSIDE = "ATHENA_CREW"  # Set for every agent started here, so none can start more.
MOST = {"workers": 6, "runs": 200, "minutes": 120, "dollars": 20.0, "hours": 7 * 24}
TOOLS = ("Bash", "Read", "Edit", "Write", "Glob", "Grep")
# What every agent needs. Anything else is a command the person named.
ALWAYS = ("athena agent task", "athena lib preflight", "athena lib show", "athena lib record")
MAX_ALLOWED, MAX_ANSWER, GRACE = 20, 1024 * 1024, 10
QUICK_SECONDS, QUICK_FAILURES = 15, 2
_COMMAND = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/:=@+-]{0,99}")
_MODEL = re.compile(r"[a-z0-9][a-z0-9.\[\]-]{1,59}")
# Allowing one of these on its own would allow every command there is.
_ANYTHING = {
    "sudo", "sh", "bash", "zsh", "fish", "env", "xargs", "eval", "exec", "ssh", "python", "python3",
    "perl", "ruby", "node", "npx", "uv", "uv run", "uvx", "uv run python", "find", "claude",
    "athena", "athena agent", "git", "make", "npm", "docker", "podman",
}  # fmt: skip


class CrewError(BoardError):
    """Why no agent was started, in words for whoever asked."""


@dataclass
class Grant:
    """What a person allowed for one project."""

    until: int
    workers: int = 2
    runs: int = 20
    minutes: int = 20
    dollars: float = 1.0
    model: str = "haiku"
    allow: list[str] = field(default_factory=list)
    used: int = 0
    spent: float = 0.0

    def over(self, now: float | None = None) -> str:
        """Why no more may start, or nothing if they may."""
        if (now or time.time()) >= self.until:
            return "The time it was turned on for has run out."
        return f"All {self.runs} runs are used." if self.used >= self.runs else ""


@dataclass
class Worker:
    task: str
    who: str  # The name on the board, which a team's hub puts the member's own before.
    name: str
    folder: Path
    place: Path
    process: subprocess.Popen
    started: float
    stopped: str = ""


def _file() -> Path:
    return settings.config_dir() / "crew.json"


@contextmanager
def _grants() -> Iterator[dict]:
    """Every project's grant, saved when this ends, with any other change held off."""
    path = _file()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "r+", encoding="utf-8") as opened:
        fcntl.flock(opened, fcntl.LOCK_EX)
        text = opened.read(MAX_ANSWER)
        try:
            found = json.loads(text) if text.strip() else {}
            if not isinstance(found, dict):
                raise ValueError
        except ValueError as exc:
            # Never read as "no limits", and never written over.
            raise CrewError(f"Couldn't read who may start agents: {path}") from exc
        before = json.dumps(found)
        yield found
        if json.dumps(found) != before:
            opened.seek(0)
            opened.truncate()
            opened.write(json.dumps(found, indent=1) + "\n")


def checked(grant: Grant) -> Grant:
    """The grant, or what's wrong with it. A file that was edited is held to the same limits."""
    numbers = {"workers": grant.workers, "runs": grant.runs, "minutes": grant.minutes}
    for name, value in numbers.items():
        if type(value) is not int or not 1 <= value <= MOST[name]:
            raise CrewError(f"{name} must be from 1 to {MOST[name]}.")
    if not isinstance(grant.dollars, int | float) or not 0 < grant.dollars <= MOST["dollars"]:
        raise CrewError(f"dollars must be more than 0 and at most {MOST['dollars']:g}.")
    if type(grant.until) is not int or grant.until > time.time() + MOST["hours"] * 3600 + 60:
        raise CrewError(f"It can be on for at most {MOST['hours']} hours.")
    if not isinstance(grant.model, str) or not _MODEL.fullmatch(grant.model):
        raise CrewError("That isn't a model's name.")
    if not isinstance(grant.allow, list) or len(grant.allow) > MAX_ALLOWED:
        raise CrewError(f"Allow at most {MAX_ALLOWED} commands.")
    for words in grant.allow:
        if not isinstance(words, str) or not _COMMAND.fullmatch(words) or words != words.strip():
            raise CrewError(f"Name a command in plain words, like: uv run pytest. Not {words!r}.")
        if " ".join(words.split()) in _ANYTHING:
            raise CrewError(f"{words!r} alone would let an agent run anything. Name more of it.")
    return grant


def grant_for(project: Path) -> Grant | None:
    with _grants() as found:
        row = found.get(str(project))
    if row is None:
        return None
    try:
        return checked(Grant(**row))
    except TypeError as exc:
        raise CrewError(f"Couldn't read who may start agents: {_file()}") from exc


def turn_on(project: Path, grant: Grant) -> None:
    checked(grant)
    with _grants() as found:
        found[str(project)] = asdict(grant)


def turn_off(project: Path) -> bool:
    """End it. A run that's going stops its agents within a few seconds."""
    with _grants() as found:
        return found.pop(str(project), None) is not None


def _spend(project: Path, runs: int = 0, dollars: float = 0.0) -> None:
    with _grants() as found:
        if row := found.get(str(project)):
            row["used"] = int(row.get("used", 0)) + runs
            row["spent"] = round(float(row.get("spent", 0.0)) + dollars, 4)


def command(grant: Grant, program: str) -> list[str]:
    """How Claude Code is started. Anything it isn't told it may do is refused, as nobody's there
    to ask. `timeout` ends it even if Athena itself is killed first."""
    allowed = [f"Bash({words} *)" for words in (*ALWAYS, *grant.allow)]
    allowed += [f"Bash({words})" for words in grant.allow]
    timeout = shutil.which("timeout")
    if not timeout:
        raise CrewError("The timeout program isn't installed, so a run couldn't be limited.")
    return [
        timeout, f"--kill-after={GRACE}", f"{grant.minutes * 60}",
        program, "-p", "--output-format", "json", "--model", grant.model,
        "--max-budget-usd", f"{grant.dollars:g}",
        "--permission-mode", "acceptEdits", "--permission-prompts", "none",
        "--tools", ",".join(TOOLS),
        "--allowedTools", ",".join([*TOOLS[1:], *allowed]),
        "--disallowedTools", "Bash(athena agent crew *)",
        # The project's own settings and notes, but not what a person allows themselves elsewhere.
        "--setting-sources", "project", "--strict-mcp-config",
        "--settings", loop_guard.setup(),
    ]  # fmt: skip


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:30].strip("-") or "task"


def branch(task: Task) -> str:
    return f"athena/{task.id}-{_slug(task.title)}"


def _git(folder: Path, *args: str) -> str:
    done = git_sync.run_git(folder, args)
    if done.returncode:
        said = agent_clean((done.stderr or done.stdout).strip(), 200).replace("\n", " ")
        raise CrewError(f"Git said no: {said}")
    return done.stdout.strip()


def worktree(project: Path, task: Task, tasks: dict[str, Task]) -> Path:
    """The task's own folder and branch, with what the tasks before it did. An earlier try's
    folder is used again, so its work isn't lost."""
    name = branch(task)
    key = loop_guard._hash(str(project))
    folder = settings.data_dir() / "crew" / key / name.partition("/")[2]
    exists = git_sync.said(project, "rev-parse", "--verify", "--quiet", f"refs/heads/{name}")
    if not (folder / ".git").exists():
        folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _git(project, "worktree", "prune")
        where = (str(folder), name) if exists else ("-b", name, str(folder), "HEAD")
        _git(project, "worktree", "add", "--quiet", *where)
    for before in task.after:
        other = f"refs/heads/{branch(tasks[before])}"
        if git_sync.said(project, "rev-parse", "--verify", "--quiet", other):
            done = git_sync.run_git(folder, ("merge", "--no-edit", "--quiet", other))
            if done.returncode:
                git_sync.run_git(folder, ("merge", "--abort"))
                raise CrewError(
                    f"What {before} did doesn't merge cleanly, so someone must join the branches."
                )
    return folder


def save(folder: Path, task: Task, who: str) -> bool:
    """Commit what an agent left in its own worktree. True if there was anything."""
    _git(folder, "add", "--all")
    if not _git(folder, "status", "--porcelain"):
        return False
    title = agent_clean(task.title, 70).replace("\n", " ")
    _git(folder, "commit", "--quiet", "--no-verify", "-m", f"{task.id}: {title}\n\nBy {who}.")
    return True


def _answer(place: Path) -> dict:
    """What Claude Code said when it ended: its words, its cost and how many turns it took."""
    try:
        with (place / "answer.json").open("rb") as opened:
            found = json.loads(opened.read(MAX_ANSWER))
    except (OSError, ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def _number(value: object) -> float:
    good = isinstance(value, int | float) and not isinstance(value, bool) and 0 <= value < 1e6
    return float(value) if good else 0.0


class Crew:
    """One run over a project's board. `tell` gets each thing that happens, as a line."""

    def __init__(
        self,
        here: board.Board,
        only: tuple[str, ...] = (),
        tell: Callable[[str], None] = lambda line: None,
        tick: float = 1.0,
    ) -> None:
        self.here, self.only, self.tell, self.tick = here, only, tell, tick
        self.project = here.project
        self.working: list[Worker] = []
        self.results: list[dict] = []
        self.ended, self.quick = "", 0
        self.place = settings.state_dir() / "crew" / loop_guard._hash(str(self.project))

    def _mine(self, task: Task) -> bool:
        """Whether this machine may work on it. On a team's board, only what its own member
        planned: someone else's words never start an agent here."""
        if self.only and task.id not in self.only:
            return False
        if not self.here.shared:
            return True
        name = str(getattr(self.here, "entry", {}).get("name", ""))
        return bool(name) and task.added_by.partition(".")[0] == name

    def _next(self, tasks: dict[str, Task]) -> Task | None:
        ready = {task.id for task in self.here.ready(tasks) if self._mine(task)}
        # Two agents never start in the same files: their branches would clash later.
        ready -= {name for name in ready if board.overlaps(tasks[name], tasks)}
        # A task is marked done a moment before its agent ends and its work is committed. Until
        # then, nothing that builds on it or shares its files may start.
        ending = {worker.task for worker in self.working}
        for name in ready.copy():
            task = tasks[name]
            paths = {path for other in ending for path in tasks[other].files}
            if ending & set(task.after) or board.share(task.files, tuple(paths)):
                ready.discard(name)
        return self.here.choose(tasks, "", ready)

    def _start(self, grant: Grant, program: str, tasks: dict[str, Task]) -> bool:
        task = self._next(tasks)
        if not task:
            return False
        number = next(n for n in range(1, 99) if all(w.name != f"crew-{n}" for w in self.working))
        name = f"crew-{number}"
        try:
            held = self.here.change("claim", task.id, who=name)
        except BoardError as exc:
            self.tell(f"{task.id}: {exc}")
            return False
        try:
            folder = worktree(self.project, held, tasks)
            place = self.place / f"{time.time_ns()}-{task.id}-{name}"
            place.mkdir(mode=0o700, parents=True)
            words = board.prompt(held, folder, name, held=True)
            (place / "prompt.txt").write_text(words, encoding="utf-8")
            env = {**os.environ, INSIDE: "1", "ATHENA_AGENT": name}
            with (place / "prompt.txt").open("rb") as said, (place / "answer.json").open("wb") as o:
                process = subprocess.Popen(
                    command(grant, program),
                    cwd=folder,
                    env=env,
                    stdin=said,
                    stdout=o,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
        except (BoardError, OSError) as exc:
            self.here.change("block", task.id, f"Couldn't start an agent: {exc}", name)
            self.results.append({"task": task.id, "result": "not started", "why": str(exc)})
            self.tell(f"{task.id} not started: {exc}")
            return True
        _spend(self.project, runs=1)
        self.working.append(Worker(task.id, held.who, name, folder, place, process, time.time()))
        self.tell(f"{task.id} started by {name}: {task.title}")
        return True

    def _finish(self, worker: Worker, tasks: dict[str, Task]) -> None:
        answer, seconds = _answer(worker.place), int(time.time() - worker.started)
        cost, task = _number(answer.get("total_cost_usd")), tasks[worker.task]
        _spend(self.project, dollars=cost)
        row = {"task": task.id, "branch": branch(task), "seconds": seconds}
        row |= {"turns": int(_number(answer.get("num_turns"))), "dollars": round(cost, 4)}
        try:
            saved = save(worker.folder, task, worker.who)
        except BoardError as exc:
            saved, row["why"] = False, str(exc)
        row["changes"] = "committed" if saved else "none"
        if task.state == "claimed" and task.who == worker.who:
            code = worker.process.returncode
            why = worker.stopped or ("It ran out of time." if code == 124 else "")
            why = why or agent_clean(str(answer.get("result", "")), 300) or f"It ended with {code}."
            words = f"The agent ended without finishing. {why}"
            try:
                self.here.change("release", task.id, words, worker.name)
            except BoardError as exc:
                row["why"] = str(exc)
            row = {"why": why, **row, "result": "unfinished"}
            self.quick = self.quick + 1 if seconds < QUICK_SECONDS else 0
        else:
            row["result"], self.quick = task.state, 0
        self.results.append(row)
        self.tell(f"{task.id} {row['result']} after {seconds} s, ${cost:.3f}, {row['branch']}")

    def _stop(self, worker: Worker, why: str) -> None:
        worker.stopped = worker.stopped or why
        for number in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(worker.process.pid, number)
                worker.process.wait(GRACE)
            except (ProcessLookupError, PermissionError):
                break
            except subprocess.TimeoutExpired:
                continue
            break

    def _stop_all(self, why: str) -> None:
        for worker in self.working:
            self._stop(worker, why)

    def _collect(self) -> None:
        over = [worker for worker in self.working if worker.process.poll() is not None]
        if over:
            tasks = self.here.tasks()
            self.working = [worker for worker in self.working if worker not in over]
            for worker in over:
                self._finish(worker, tasks)

    def run(self) -> dict:
        """Work through the board until nothing is left to start, or a limit is reached."""
        if os.environ.get(INSIDE):
            raise CrewError("An agent Athena started can't start others. Add a task instead.")
        if not (self.project / ".git").exists():
            raise CrewError("Agents need a Git repository, so each can work in its own worktree.")
        program = shutil.which("claude")
        if not program:
            raise CrewError("Claude Code isn't installed. It's the only agent Athena can start.")
        self.place.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = os.open(self.place / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(lock, "w") as opened:
            try:
                fcntl.flock(opened, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CrewError("Agents are already being started for this project.") from exc
            try:
                self._work(program)
            except BaseException:
                # Ctrl+C too: no agent is left behind, and no task is left held.
                self._stop_all("It was stopped.")
                self._collect()
                raise
        return {"ended": self.ended, "runs": self.results}

    def _work(self, program: str) -> None:
        looked = 0.0
        while True:
            grant = grant_for(self.project)
            if grant is None:
                self._stop_all("Starting agents was turned off.")
                self._collect()
                self.ended = "Starting agents isn't turned on for this project."
                return
            before = len(self.working)
            self._collect()
            self.ended = grant.over()
            if self.quick >= QUICK_FAILURES:
                self.ended = "Agents kept ending at once, so no more were started. See why above."
            # A team's board is another machine's, so it isn't asked every second.
            due = time.time() - looked >= (15 if self.here.shared else 0)
            if not self.ended and (due or len(self.working) < before or not self.working):
                looked = time.time()
                while len(self.working) < grant.workers and not grant.over():
                    if not self._start(grant, program, self.here.tasks()):
                        break
                    grant = grant_for(self.project) or grant
            if not self.working:
                self.ended = self.ended or "Nothing is left to start."
                return
            time.sleep(self.tick)
