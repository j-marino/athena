"""Reads levels. A level is plain data, so adding one means adding a file."""

import functools
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from athena.tools.games import checks

LEVELS_DIR = Path(__file__).resolve().parent / "levels"
FORMAT = 1
MAX_TEXT = 4000
_LEVEL_ID = re.compile(r"[a-z0-9-]{1,40}/[a-z0-9-]{1,60}")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


class LevelError(Exception):
    """A level file can't be used."""


@dataclass(frozen=True)
class Level:
    id: str
    title: str
    order: int
    goal: str
    brief: str
    needs: tuple[str, ...]
    teaches: tuple[str, ...]
    revision: int
    cwd: str
    files: tuple[tuple[str, str], ...]
    script: str
    checks: tuple[dict, ...]
    feedback: tuple[dict, ...]
    hints: tuple[str, ...]
    solutions: tuple[dict, ...]
    not_solutions: tuple[dict, ...]
    what_changed: str
    bites: str

    @property
    def subject(self) -> str:
        return self.id.split("/", 1)[0]

    @property
    def name(self) -> str:
        return self.id.split("/", 1)[1]


def safe_relative(path: object) -> str:
    """A path inside the level's folder. Nothing a level names may lead anywhere else."""
    if not isinstance(path, str) or not path or "\\" in path or _CONTROL.search(path):
        raise LevelError(f"Not a usable path: {path!r}")
    parts = PurePosixPath(path)
    if parts.is_absolute() or ".." in parts.parts:
        raise LevelError(f"A path must stay inside the level's folder: {path!r}")
    return path


def _text(data: dict, key: str, default: str | None = None) -> str:
    value = data.get(key, default)
    if not isinstance(value, str) or len(value) > MAX_TEXT or _CONTROL.search(value):
        raise LevelError(f"'{key}' must be plain text of up to {MAX_TEXT} characters.")
    return value


def _solutions(items: object, expect: bool) -> tuple[dict, ...]:
    if not isinstance(items, list):
        raise LevelError("Solutions must be a list.")
    for item in items:
        run = item.get("run") if isinstance(item, dict) else None
        if not isinstance(run, list) or not run or not all(isinstance(r, str) for r in run):
            raise LevelError("Each solution needs a 'run' list of commands.")
        _text(item, "why")
        if expect:
            _text(item, "expect_says", "")
    return tuple(items)


def parse(text: str, source: str = "") -> Level:
    """Check a level completely before anything in it is used."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LevelError(f"{source}: {exc}") from exc
    if data.get("format") != FORMAT:
        raise LevelError(f"{source}: this needs 'format = {FORMAT}'.")
    level_id = data.get("id")
    if not isinstance(level_id, str) or not _LEVEL_ID.fullmatch(level_id):
        raise LevelError(f"{source}: the id must look like git/wrong-branch.")
    setup = data.get("setup", {})
    files = tuple(
        (safe_relative(item.get("path")), _text(item, "text")) for item in setup.get("files", [])
    )
    level_checks = tuple(data.get("checks", []))
    if not level_checks:
        raise LevelError(f"{source}: a level needs at least one check.")
    feedback = tuple(data.get("feedback", []))
    try:
        for check in level_checks:
            checks.validate(check)
        for item in feedback:
            _text(item, "says")
            checks.validate(item["when"])
            if "unless" in item:
                checks.validate(item["unless"])
    except (checks.CheckError, KeyError, TypeError) as exc:
        raise LevelError(f"{source}: {exc}") from exc
    hints = data.get("hints", {}).get("steps", [])
    if not isinstance(hints, list) or not all(isinstance(hint, str) for hint in hints):
        raise LevelError(f"{source}: hints.steps must be a list of text.")
    explain = data.get("explain", {})
    return Level(
        id=level_id,
        title=_text(data, "title"),
        order=int(data.get("order", 0)),
        goal=_text(data, "goal"),
        brief=_text(data, "brief", ""),
        needs=tuple(str(item) for item in data.get("needs", [])),
        teaches=tuple(str(item) for item in data.get("teaches", [])),
        revision=int(data.get("revision", 1)),
        cwd=safe_relative(setup.get("cwd", ".")),
        files=files,
        script=_text(setup, "script", ""),
        checks=level_checks,
        feedback=feedback,
        hints=tuple(hints),
        solutions=_solutions(data.get("solutions", []), False),
        not_solutions=_solutions(data.get("not_solutions", []), True),
        what_changed=_text(explain, "what_changed", ""),
        bites=_text(explain, "bites", ""),
    )


def load_file(path: Path) -> Level:
    try:
        return parse(path.read_text(encoding="utf-8"), path.name)
    except (OSError, UnicodeError) as exc:
        raise LevelError(f"{path.name}: {exc}") from exc


@functools.cache
def _load_all() -> tuple[Level, ...]:
    found = [load_file(path) for path in sorted(LEVELS_DIR.rglob("*.toml"))]
    return tuple(sorted(found, key=lambda level: (level.subject, level.order, level.id)))


def all_levels() -> list[Level]:
    return list(_load_all())


def get(level_id: str) -> Level | None:
    return next((level for level in _load_all() if level.id == level_id), None)


def next_after(level: Level) -> Level | None:
    subject = [item for item in _load_all() if item.subject == level.subject]
    at = subject.index(level)
    return subject[at + 1] if at + 1 < len(subject) else None


def position(level: Level) -> tuple[int, int]:
    subject = [item for item in _load_all() if item.subject == level.subject]
    return subject.index(level) + 1, len(subject)
