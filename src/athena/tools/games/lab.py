"""A level's throwaway world: its folder on disk, and building, checking and clearing it.

Everything a level runs happens in the sandbox. On your real system, Athena only ever creates the
level's own files in a brand-new folder, and never follows anything a learner put there.
"""

import os
import shutil
import threading
from functools import partial
from pathlib import Path

from athena.core import sandbox
from athena.tools.games import checks
from athena.tools.games.levels import Level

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
}


class LabError(Exception):
    """A level's folder couldn't be set up."""


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "athena" / "games"


def run_dir(level: Level, root: Path | None = None) -> Path:
    return (root or cache_dir() / "run") / level.id.replace("/", "__")


def lab_dir(level: Level, root: Path | None = None) -> Path:
    return run_dir(level, root) / "lab"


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
    _write_new(lab, ".gitconfig", _GITCONFIG)
    for relative, text in level.files:
        _write_new(lab, relative, text)
    if level.script:
        done = sandbox.run_in_lab(lab, ["bash", "-euc", level.script], env=_SETUP_ENV, timeout=30)
        if done.exit_code != 0:
            raise LabError(f"Setting up this level failed: {done.output[-400:]}")
    return lab


def exists(level: Level, root: Path | None = None) -> bool:
    lab = lab_dir(level, root)
    try:
        return any(lab.iterdir())
    except OSError:
        return False


def clear(level: Level, root: Path | None = None) -> None:
    """Throw a level's world away, from inside the sandbox.

    A learner may have made unreadable folders or links, and a link must never lead a delete
    anywhere else. Inside, only this folder exists to be deleted.
    """
    lab = lab_dir(level, root)
    if lab.is_dir():
        sandbox.run_in_lab(
            lab,
            [
                "bash",
                "-c",
                f"chmod -R u+rwX {sandbox.LAB_DIR} 2>/dev/null; "
                f"find {sandbox.LAB_DIR} -mindepth 1 -delete",
            ],
            timeout=60,
        )
        if any(lab.iterdir()):
            raise LabError("Some of this level's files couldn't be removed.")
    control = run_dir(level, root) / "control"
    # Only Athena writes here, and the lab sees it read-only.
    shutil.rmtree(control, ignore_errors=True)


def forget(level: Level, root: Path | None = None) -> None:
    """Clear a world and remove its now-empty folders."""
    clear(level, root)
    for folder in (lab_dir(level, root), run_dir(level, root)):
        try:
            folder.rmdir()
        except OSError:
            pass


def _runner(lab: Path, stop: threading.Event | None = None):
    return partial(sandbox.run_in_lab, lab, read_only=True, timeout=10, stop=stop)


def failing(level: Level, root: Path | None = None) -> list[dict]:
    """The checks that don't pass yet. An empty list means it's solved."""
    run = _runner(lab_dir(level, root))
    return [check for check in level.checks if not checks.evaluate(run, check)]


def solved(level: Level, root: Path | None = None) -> bool:
    run = _runner(lab_dir(level, root))
    return all(checks.evaluate(run, check) for check in level.checks)


def near_miss(level: Level, root: Path | None = None) -> str:
    """The first thing a level says about a wrong state it recognises."""
    run = _runner(lab_dir(level, root))
    for item in level.feedback:
        if checks.evaluate(run, item["when"]) and not (
            "unless" in item and checks.evaluate(run, item["unless"])
        ):
            return item["says"]
    return ""


def run_commands(level: Level, commands: list[str], root: Path | None = None) -> sandbox.RunResult:
    """Run a level's own solution, non-interactively. Only `games verify` and tests do this."""
    workdir = f"{sandbox.LAB_DIR}/{level.cwd}" if level.cwd != "." else sandbox.LAB_DIR
    script = "\n".join(commands)
    return sandbox.run_in_lab(
        lab_dir(level, root), ["bash", "-c", script], env=_SETUP_ENV, workdir=workdir, timeout=30
    )
