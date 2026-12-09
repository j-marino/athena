"""Your code for a level, and the throwaway copy that gets built.

Two folders, kept apart on purpose:

- The work folder is yours, in ~/.local/share/athena/systems/work/. Open it in any editor. Athena
  writes the starting files into it once, when it's new, and never again. Only `reset` removes it,
  and only after you've said yes. Solving a level leaves it alone.
- The build folder is Athena's, in ~/.cache/athena/systems/build/. Each check copies your code
  there inside the sandbox, adds Athena's tests to the copy, and builds it. Your folder is read-only
  while that happens, so nothing a build does can change your code. `CARGO_HOME` and `target/` are
  here too, and it can be deleted at any time.

Athena's tests sit in a private folder the sandbox only sees read-only, so nothing a learner's
program does can change them for later runs.
"""

import os
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from athena.core import sandbox, settings
from athena.tools.systems import toolchain
from athena.tools.systems.levels import FileText, Level, Subject

WORK_INSIDE = "/work"
HIDDEN_INSIDE = "/athena-hidden"
PROJECT_INSIDE = f"{sandbox.LAB_DIR}/project"
STALE_DAYS = 30
MAX_WATCHED = 2000
_SKIP_WHEN_WATCHING = {"target", ".git"}
# Hidden tests stay out of `cargo fmt`, and the copy leaves out what a host-side build left behind.
_SYNC = f"""
chmod -R u+rwX {PROJECT_INSIDE} 2>/dev/null || true
rm -rf {PROJECT_INSIDE}
mkdir -p {PROJECT_INSIDE}
cd {WORK_INSIDE}
for entry in * .[!.]*; do
  [ -e "$entry" ] || [ -L "$entry" ] || continue
  case "$entry" in target|.git) continue ;; esac
  cp -r "$entry" {PROJECT_INSIDE}/
done
for overlay in "$@"; do
  cp -r "$overlay"/. {PROJECT_INSIDE}/
done
"""


class WorkspaceError(Exception):
    """A level's folder couldn't be set up."""


@dataclass(frozen=True)
class Place:
    """Where a level's folders go. Tests and `verify` use their own, away from your code."""

    work_root: Path
    build_root: Path


def _cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "athena" / "systems"


def default_place() -> Place:
    return Place(settings.data_dir() / "systems" / "work", _cache_dir() / "build")


def temporary_place(root: Path) -> Place:
    return Place(root / "work", root / "build")


def work_dir(level: Level, place: Place | None = None) -> Path:
    place = place or default_place()
    return place.work_root / level.subject / level.name


def build_dir(level: Level, place: Place | None = None) -> Path:
    place = place or default_place()
    return place.build_root / level.id.replace("/", "__")


def exists(level: Level, place: Place | None = None) -> bool:
    try:
        return any(work_dir(level, place).iterdir())
    except OSError:
        return False


def _write_new(base: Path, relative: str, text: str) -> None:
    """Create one file, refusing anything already there, and never following a link."""
    target = base / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write(text)


def starting_files(level: Level, subject: Subject) -> list[FileText]:
    """The language's usual files, like Cargo.toml, unless a level has its own."""
    own = {item.path for item in level.start}
    return [item for item in subject.template if item.path not in own] + list(level.start)


def start(level: Level, subject: Subject, place: Place | None = None) -> Path:
    """Make your folder for this level, if it isn't there yet. An existing one is left alone."""
    folder = work_dir(level, place)
    if exists(level, place):
        return folder
    try:
        folder.mkdir(parents=True, exist_ok=True, mode=0o755)
        for item in starting_files(level, subject):
            _write_new(folder, item.path, item.text)
    except OSError as exc:
        raise WorkspaceError(f"This level's files couldn't be made: {exc}") from exc
    return folder


def _hidden_root() -> Path:
    folder = _cache_dir() / "hidden"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder


def write_overlay(root: Path, name: str, files: tuple[FileText, ...]) -> str:
    """Files to lay over the copy, in a private new folder. Returns where the sandbox sees them."""
    folder = root / name
    for item in files:
        _write_new(folder, item.path, item.text)
    folder.mkdir(parents=True, exist_ok=True)
    return f"{HIDDEN_INSIDE}/{name}"


def new_overlay_root() -> Path:
    return Path(tempfile.mkdtemp(prefix="check-", dir=_hidden_root()))


def run(
    level: Level,
    subject: Subject,
    command: list[str],
    *,
    place: Place | None = None,
    timeout: int = 60,
    stop: threading.Event | None = None,
    overlays: Path | None = None,
    workdir: str = sandbox.LAB_DIR,
) -> sandbox.RunResult:
    """Run one command in the sandbox for this level. Your own folder is read-only here."""
    build = build_dir(level, place)
    build.mkdir(parents=True, exist_ok=True, mode=0o700)
    extra = ["--ro-bind", str(work_dir(level, place)), WORK_INSIDE]
    if overlays is not None:
        extra += ["--ro-bind", str(overlays), HIDDEN_INSIDE]
    extra += toolchain.sandbox_words(subject)
    return sandbox.run_in_lab(
        build, command, timeout=timeout, stop=stop, extra=extra, workdir=workdir
    )


def sync(
    level: Level,
    subject: Subject,
    *,
    place: Place | None = None,
    stop: threading.Event | None = None,
    overlays: Path | None = None,
    layers: tuple[str, ...] = (),
) -> sandbox.RunResult:
    """Make a fresh copy of your code to build, with these extra files on top of it.

    Modification times aren't kept. cargo trusts them, so a file swapped back to an older one
    would otherwise look unchanged and the old build would be tested.
    """
    return run(
        level,
        subject,
        ["bash", "-euc", _SYNC, "athena-sync", *layers],
        place=place,
        timeout=60,
        stop=stop,
        overlays=overlays,
    )


def changes_signature(level: Level, place: Place | None = None) -> tuple:
    """A fingerprint of your folder, to notice a save. Only names, sizes and times are looked at."""
    found: list[tuple] = []
    for top, folders, files in os.walk(work_dir(level, place), followlinks=False):
        folders[:] = [name for name in folders if name not in _SKIP_WHEN_WATCHING]
        for name in sorted(files):
            try:
                info = os.lstat(os.path.join(top, name))
            except OSError:
                continue
            found.append((top, name, info.st_size, info.st_mtime_ns))
        if len(found) > MAX_WATCHED:
            break
    return tuple(sorted(found))


def _wipe(folder: Path) -> bool:
    """Empty a folder from inside the sandbox.

    Builds can leave odd files, and a link must never lead a delete anywhere else. Inside, only this
    folder exists to be deleted.
    """
    sandbox.run_in_lab(
        folder,
        [
            "bash",
            "-c",
            f"chmod -R u+rwX {sandbox.LAB_DIR} 2>/dev/null; "
            f"find {sandbox.LAB_DIR} -mindepth 1 -delete",
        ],
        timeout=120,
    )
    return not any(folder.iterdir())


def _remove(folder: Path) -> None:
    try:
        empty = not any(folder.iterdir())
    except OSError:
        return
    if not empty and not _wipe(folder):
        raise WorkspaceError(f"Some files in {folder} couldn't be removed.")
    folder.rmdir()


def clear_build(level: Level, place: Place | None = None) -> None:
    """Throw away a level's build folder. Your code isn't in it."""
    _remove(build_dir(level, place))


def reset(level: Level, place: Place | None = None) -> None:
    """Delete your code for this level, and its build. Callers ask you first."""
    clear_build(level, place)
    _remove(work_dir(level, place))


def build_folders(place: Place | None = None) -> list[Path]:
    root = (place or default_place()).build_root
    try:
        entries = list(os.scandir(root))
    except OSError:
        return []
    return sorted(Path(item.path) for item in entries if item.is_dir(follow_symlinks=False))


def clean_builds(place: Place | None = None) -> tuple[int, list[str]]:
    """Delete every build folder. Your own code stays. Returns how many, and any that wouldn't go."""
    removed, stuck = 0, []
    for folder in build_folders(place):
        try:
            _remove(folder)
            removed += 1
        except (WorkspaceError, OSError):
            stuck.append(folder.name)
    shutil.rmtree(_cache_dir() / "hidden", ignore_errors=True)
    return removed, stuck


def remove_stale(place: Place | None = None, days: int = STALE_DAYS) -> int:
    """Clear builds not used for a while. They're only a cache."""
    if not sandbox.available():
        return 0
    limit = time.time() - days * 86400
    removed = 0
    for folder in build_folders(place):
        try:
            if folder.stat().st_mtime >= limit:
                continue
            _remove(folder)
            removed += 1
        except (WorkspaceError, OSError):
            continue
    return removed
