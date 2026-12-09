"""A level's throwaway world: its folder on disk, and building, checking and clearing it.

Everything a level runs happens in the sandbox. On your real system, Athena only ever creates the
level's own files in a brand-new folder, and never follows anything a learner put there.
"""

import os
import re
import shutil
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
from pathlib import Path

from athena.core import sandbox
from athena.tools.games import checks, cluster, containers, levels, netlab, progress
from athena.tools.games.levels import Level

STALE_DAYS = 30
SOLUTION_SECONDS = 60
NO_NAMESPACES = (
    "This level has its own private network, and this system doesn't allow that inside a sandbox. "
    "Some systems restrict user namespaces. On Ubuntu, see its notes on AppArmor and "
    "unprivileged_userns."
)
_GITCONFIG = """\
[user]
\tname = Sam Learner
\temail = sam@example.invalid
[init]
\tdefaultBranch = main
[advice]
\tdetachedHead = false
[core]
\teditor = nano
[safe]
\tdirectory = *
"""
# Fixed, so a level's history and hashes are the same every time.
_SETUP_ENV = {
    "GIT_AUTHOR_DATE": "2026-01-15T10:00:00+0000",
    "GIT_COMMITTER_DATE": "2026-01-15T10:00:00+0000",
    "TZ": "UTC",
    "LC_ALL": "C",
    "ATHENA_SECRET": sandbox.LAB_SECRET_DIR,
}
# Lets a solution end with 'game answer VALUE' when there's no lab shell to take it.
_ANSWER_MARK = "@@athena-answer@@"
_ANSWER_SHIM = (
    f'game() {{ if [ "$1" = answer ]; then shift; printf "\\n{_ANSWER_MARK}%s\\n" "$*"; fi; }}\n'
)
_GIVEN = re.compile(re.escape(_ANSWER_MARK) + r"(.*)")


class LabError(Exception):
    """A level's folder couldn't be set up."""


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "athena" / "games"


def runs_dir(root: Path | None = None) -> Path:
    return root or cache_dir() / "run"


def run_dir(level: Level, root: Path | None = None) -> Path:
    return runs_dir(root) / level.id.replace("/", "__")


def lab_dir(level: Level, root: Path | None = None) -> Path:
    return run_dir(level, root) / "lab"


def secret_dir(level: Level, root: Path | None = None) -> Path:
    """What only setup and checks can see, like the answer to a level."""
    folder = run_dir(level, root) / "secret"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder


def control_dir(level: Level, root: Path | None = None) -> Path:
    return run_dir(level, root) / "control"


def identity_binds(level: Level, root: Path | None = None) -> list[str]:
    """One plain user for setup, checks and solutions, as the learner's own shell has.

    Without this they'd see this system's real /etc/passwd, so a setup script could write your
    username into the lab without meaning to, the way ssh-keygen does in a key's comment.
    """
    folder = run_dir(level, root) / "identity"
    if not (folder / "passwd").is_file():
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        netlab.write_identity(folder)
    return [
        arg
        for name in ("passwd", "group")
        for arg in ("--ro-bind", str(folder / name), f"/etc/{name}")
    ]


def state_dir(level: Level, root: Path | None = None) -> Path:
    """Where a running lab's servers keep what should survive leaving and coming back."""
    folder = run_dir(level, root) / "state"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder


def why_not(level: Level) -> str:
    """Why this level can't be played on this system, in plain words, or nothing if it can."""
    if level.backend == "read":
        return ""
    if not sandbox.available():
        return (
            "Levels run in a sandbox, and bubblewrap isn't installed. "
            "Install it with your package manager, for example: sudo dnf install bubblewrap"
        )
    missing = levels.missing_programs(level)
    if missing:
        return f"This level needs {', '.join(missing)}. 'athena games needs' says how to get it."
    if level.backend == "netlab" and not netlab.available():
        return NO_NAMESPACES
    if level.backend == "container":
        return containers.why_not()
    if level.backend == "cluster":
        return cluster.why_not()
    return ""


def live_options(level: Level, root: Path | None, service: containers.Service | None) -> dict:
    """What a running lab has that a plain one doesn't, for lab_arguments."""
    if level.backend == "cluster":
        return cluster.sandbox_options(state_dir(level, root))
    if level.backend == "container" and service is not None:
        return service.sandbox_options(state_dir(level, root))
    return {}


def start_service(level: Level, root: Path | None = None) -> containers.Service | None:
    """Podman's service, for a container level. Everything else starts inside the sandbox."""
    if level.backend != "container":
        return None
    service = containers.Service(run_dir(level, root), lab_dir(level, root))
    try:
        service.start()
    except containers.ContainerError as exc:
        raise LabError(str(exc)) from exc
    return service


def _write_new(base: Path, relative: str, text: str) -> None:
    """Create one file, refusing anything already there, and never following a link."""
    target = base / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write(text)


def build(level: Level, root: Path | None = None) -> Path:
    """Make the level's world. It must start empty, so setup can't touch anything a learner made."""
    lab = lab_dir(level, root)
    lab.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lab.mkdir(mode=0o700, exist_ok=True)
    if any(lab.iterdir()):
        raise LabError("This level's folder isn't empty. Reset it first.")
    try:
        _write_new(lab, ".gitconfig", _GITCONFIG)
        for relative, text in level.files:
            _write_new(lab, relative, text)
    except OSError as exc:
        raise LabError(f"This level's files couldn't be made: {exc}") from exc
    if level.script:
        done = sandbox.run_in_lab(
            lab,
            ["bash", "-euc", level.script],
            env=_SETUP_ENV,
            timeout=30,
            secret=secret_dir(level, root),
            secret_writable=True,
            extra=identity_binds(level, root),
        )
        if done.exit_code != 0:
            raise LabError(f"Setting up this level failed: {done.output[-400:]}")
    _stamp(level, root)
    return lab


def _stamp_file(run: Path) -> Path:
    return run / "played"


def _stamp(level: Level, root: Path | None = None) -> None:
    """Note the revision and the time. Only Athena writes here, and the lab can't see it."""
    file = _stamp_file(run_dir(level, root))
    temporary = file.with_name(f".{file.name}.tmp")
    temporary.write_text(str(level.revision), encoding="utf-8")
    os.replace(temporary, file)


def touch(level: Level, root: Path | None = None) -> None:
    """Remember that this run is still wanted, so it isn't cleared as stale."""
    # Only the time changes: the revision stays the one this run began with.
    try:
        os.utime(_stamp_file(run_dir(level, root)))
    except OSError:
        pass


def changed_since_start(level: Level, root: Path | None = None) -> bool:
    """Whether Athena's version of this level changed after this run began."""
    try:
        return _stamp_file(run_dir(level, root)).read_text(encoding="utf-8") != str(level.revision)
    except OSError:
        return False


def exists(level: Level, root: Path | None = None) -> bool:
    lab = lab_dir(level, root)
    try:
        return any(lab.iterdir())
    except OSError:
        return False


def _wipe(folder: Path) -> bool:
    """Empty a folder from inside the sandbox.

    A learner may have made unreadable folders or links, and a link must never lead a delete
    anywhere else. Inside, only this folder exists to be deleted.
    """
    sandbox.run_in_lab(
        folder,
        [
            "bash",
            "-c",
            f"chmod -R u+rwX {sandbox.LAB_DIR} 2>/dev/null; "
            f"find {sandbox.LAB_DIR} -mindepth 1 -delete",
        ],
        timeout=60,
    )
    return not any(folder.iterdir())


def _clear_run(run: Path) -> None:
    # Containers can leave files owned by their own users, which this user can only remove
    # from podman's user namespace. It must come first, or the wipe below can't finish.
    containers.wipe(run)
    for name in ("lab", "secret", "state"):
        folder = run / name
        if folder.is_dir() and any(folder.iterdir()) and not _wipe(folder):
            raise LabError("Some of this level's files couldn't be removed.")
    # Only Athena writes these, and the lab sees them read-only.
    shutil.rmtree(run / "control", ignore_errors=True)
    shutil.rmtree(run / "identity", ignore_errors=True)


def clear(level: Level, root: Path | None = None) -> None:
    """Throw a level's world away."""
    _clear_run(run_dir(level, root))


def _remove_run(run: Path) -> None:
    _clear_run(run)
    _stamp_file(run).unlink(missing_ok=True)
    for folder in (run / "lab", run / "secret", run / "state", run):
        try:
            folder.rmdir()
        except OSError:
            pass


def forget(level: Level, root: Path | None = None) -> None:
    """Clear a world and remove its now-empty folders."""
    _remove_run(run_dir(level, root))


def saved_runs(root: Path | None = None) -> list[Path]:
    """Every run folder Athena made. A link found here isn't Athena's, so it's left alone."""
    try:
        entries = list(os.scandir(runs_dir(root)))
    except OSError:
        return []
    return sorted(Path(item.path) for item in entries if item.is_dir(follow_symlinks=False))


def clean_all(root: Path | None = None) -> tuple[int, list[str]]:
    """Delete every saved run. Returns how many went, and the names of any that wouldn't."""
    removed, stuck = 0, []
    for run in saved_runs(root):
        try:
            _remove_run(run)
        except LabError:
            stuck.append(run.name)
            continue
        removed += not run.exists()
    return removed, stuck


def remove_stale(root: Path | None = None, days: int = STALE_DAYS, now: float | None = None) -> int:
    """Remove unsolved runs not played for a while. A solved run you kept is left alone."""
    if not sandbox.available():
        return 0
    limit = (time.time() if now is None else now) - days * 86400
    solved = progress.load()
    removed = 0
    for run in saved_runs(root):
        try:
            stamp = _stamp_file(run)
            played = (stamp if stamp.exists() else run).stat().st_mtime
        except OSError:
            continue
        if played >= limit or run.name.replace("__", "/", 1) in solved:
            continue
        try:
            _remove_run(run)
        except (LabError, OSError):
            continue
        removed += not run.exists()
    return removed


def _runs_nothing(_argv: list[str]) -> sandbox.RunResult:
    raise AssertionError("A read level only ever compares an answer, and runs nothing.")


def runner(
    level: Level,
    root: Path | None = None,
    *,
    live: checks.Call | None = None,
    given: str | None = None,
    stop: threading.Event | None = None,
) -> checks.Runner:
    if level.backend == "read":
        return checks.Runner(_runs_nothing, None, given)
    static = partial(
        sandbox.run_in_lab,
        lab_dir(level, root),
        read_only=True,
        timeout=checks.MAX_CHECK_SECONDS + 2,
        stop=stop,
        secret=secret_dir(level, root),
        extra=identity_binds(level, root),
    )
    return checks.Runner(static, live, given)


def failing(level: Level, root: Path | None = None, **options) -> list[dict]:
    """The checks that don't pass yet. An empty list means it's solved."""
    run = runner(level, root, **options)
    return [check for check in level.checks if not checks.evaluate(run, check)]


def solved(level: Level, root: Path | None = None, **options) -> bool:
    run = runner(level, root, **options)
    return all(checks.evaluate(run, check) for check in level.checks)


def near_miss(level: Level, root: Path | None = None, **options) -> str:
    """The first thing a level says about a wrong state it recognises."""
    run = runner(level, root, **options)
    for item in level.feedback:
        if checks.evaluate(run, item["when"]) and not (
            "unless" in item and checks.evaluate(run, item["unless"])
        ):
            return item["says"]
    return ""


def run_commands(level: Level, commands: list[str], root: Path | None = None) -> sandbox.RunResult:
    """Run a level's own solution, non-interactively. Only `games verify` and tests do this."""
    return sandbox.run_in_lab(
        lab_dir(level, root),
        ["bash", "-c", _ANSWER_SHIM + "\n".join(commands)],
        env=_SETUP_ENV,
        workdir=level.workdir,
        timeout=30,
        extra=identity_binds(level, root),
    )


def given_answer(output: str) -> str | None:
    """What a solution said with 'game answer', if it did. The last one counts, as in a lab."""
    found = _GIVEN.findall(output)
    return found[-1] if found else None


class Attempt:
    """One fresh try at a level, for `games verify` and tests. Nothing here needs a terminal."""

    def __init__(self, level: Level, root: Path | None, world: netlab.World | None) -> None:
        self.level = level
        self.root = root
        self.world = world
        self.given: str | None = None

    def _read_answer(self, commands: list[str]) -> sandbox.RunResult:
        """A read level runs nothing, so its solutions can only say an answer."""
        for command in commands:
            word, _, rest = command.partition(" game answer ")
            self.given = rest.strip() if word == "" else command.removeprefix("game answer ")
        return sandbox.RunResult("", 0, False, False)

    @property
    def _options(self) -> dict:
        return {"live": self.world.call if self.world else None, "given": self.given}

    def run(self, commands: list[str]) -> sandbox.RunResult:
        if self.level.backend == "read":
            return self._read_answer(commands)
        if self.world is None:
            done = run_commands(self.level, commands, self.root)
        else:
            script = f"cd {self.level.workdir}\n{_ANSWER_SHIM}" + "\n".join(commands)
            done = self.world.call(["bash", "-c", script], timeout=SOLUTION_SECONDS)
        said = given_answer(done.output)
        if said is not None:
            self.given = said
        return done

    def solved(self) -> bool:
        return solved(self.level, self.root, **self._options)

    def failing(self) -> list[dict]:
        return failing(self.level, self.root, **self._options)

    def near_miss(self) -> str:
        return near_miss(self.level, self.root, **self._options)


@contextmanager
def attempt(level: Level, root: Path | None = None) -> Iterator[Attempt]:
    """Build the level from nothing, and start its lab if it has one."""
    if level.backend == "read":
        yield Attempt(level, root, None)
        return
    clear(level, root)
    build(level, root)
    world = None
    service = None
    try:
        service = start_service(level, root)
        if level.is_live:
            world = netlab.World(
                lab_dir(level, root),
                netlab.prepare(control_dir(level, root), level, ""),
                level,
                live_options(level, root, service),
                cluster.START_SECONDS if level.backend == "cluster" else 0,
            )
            world.start()
        yield Attempt(level, root, world)
    finally:
        if world is not None:
            world.stop()
        if service is not None:
            service.stop()
