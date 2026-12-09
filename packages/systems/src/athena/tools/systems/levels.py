"""Reads languages and levels. Both are plain data, so adding one means adding a file.

A language is a folder under levels/ with a `subject.toml`. That file says which programs it needs,
which commands build, test, lint and format it, and which chapters it has. So C and C++ can be added
as folders, with no change here, as `tests/systems/test_new_language.py` proves.

Nothing in a level runs on your system. It's checked here, and only ever used inside the sandbox.
"""

import functools
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from athena.tools.systems import visuals
from athena.tools.systems.visuals import Visual, VisualError

LEVELS_DIR = Path(__file__).resolve().parent / "levels"
FORMAT = 1
SUBJECT_FILE = "subject.toml"
ERRORS_FILE = "errors.toml"
MAX_TEXT = 6000
MAX_CODE = 64000
MAX_FILES = 40
CHECK_TYPES = ("tests", "lint", "format", "catches")
_LEVEL_ID = re.compile(r"[a-z0-9-]{1,40}/[a-z0-9-]{1,60}")
_PROGRAM = re.compile(r"[A-Za-z0-9._+-]{1,60}")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


class LevelError(Exception):
    """A level or language file can't be used."""


@dataclass(frozen=True)
class FileText:
    path: str
    text: str


@dataclass(frozen=True)
class Step:
    """One command a language offers, like its test command."""

    run: tuple[str, ...]
    diagnostics: str = "plain"  # How to read its errors: "cargo-json", or just show them.
    results: str = "exit"  # How to read its result: "libtest", or by the exit code alone.
    programs: tuple[str, ...] = ()  # What it needs beyond the language's usual programs.
    timeout: int = 60


@dataclass(frozen=True)
class Chapter:
    id: str
    title: str
    link: str = ""


@dataclass(frozen=True)
class Subject:
    name: str
    title: str
    about: str = ""
    order: int = 100
    locate: str = "system"  # How to find the compiler: "rustc-sysroot", or already on the system.
    programs: tuple[str, ...] = ()
    env: dict = field(default_factory=dict)
    install: dict = field(default_factory=dict)
    install_notes: tuple[str, ...] = ()
    steps: dict = field(default_factory=dict)
    chapters: tuple[Chapter, ...] = ()
    template: tuple[FileText, ...] = ()
    error_link: str = ""
    # What each compiler error means in plain English, by its code.
    errors: dict = field(default_factory=dict)

    def chapter(self, chapter_id: str) -> Chapter | None:
        return next((item for item in self.chapters if item.id == chapter_id), None)


@dataclass(frozen=True)
class Attempt:
    """A solution or a wrong answer: files to write over the starting ones."""

    why: str
    files: tuple[FileText, ...]
    expect_says: str = ""
    expect_error: str = ""


@dataclass(frozen=True)
class Level:
    id: str
    title: str
    chapter: str
    order: int
    goal: str
    brief: str
    open_file: str
    book: str
    teaches: tuple[str, ...]
    revision: int
    start: tuple[FileText, ...]
    hidden: tuple[FileText, ...]
    checks: tuple[dict, ...]
    feedback: tuple[dict, ...]
    hints: tuple[str, ...]
    solutions: tuple[Attempt, ...]
    not_solutions: tuple[Attempt, ...]
    what_changed: str
    bites: str
    real_world: str
    simplified: str
    links: tuple[str, ...]
    visuals: tuple[Visual, ...]
    start_error: str = ""
    needs: tuple[str, ...] = ()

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


def _text(data: dict, key: str, default: str | None = None, limit: int = MAX_TEXT) -> str:
    value = data.get(key, default)
    if not isinstance(value, str) or len(value) > limit or _CONTROL.search(value):
        raise LevelError(f"'{key}' must be plain text of up to {limit} characters.")
    return value


def _words(data: dict, key: str) -> tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise LevelError(f"'{key}' must be a list of text.")
    if any(len(item) > MAX_TEXT or _CONTROL.search(item) for item in value):
        raise LevelError(f"'{key}' must be plain text.")
    return tuple(value)


def parse_files(items: object) -> tuple[FileText, ...]:
    if not isinstance(items, list) or len(items) > MAX_FILES:
        raise LevelError(f"A level can have up to {MAX_FILES} files in one list.")
    return tuple(
        FileText(safe_relative(item.get("path")), _text(item, "text", limit=MAX_CODE))
        for item in items
    )


def _attempts(items: object, expect: bool) -> tuple[Attempt, ...]:
    if not isinstance(items, list):
        raise LevelError("Solutions must be a list.")
    found = []
    for item in items:
        files = parse_files(item.get("files"))
        if not files:
            raise LevelError("Each solution needs at least one file.")
        found.append(
            Attempt(
                why=_text(item, "why"),
                files=files,
                expect_says=_text(item, "expect_says", "") if expect else "",
                expect_error=_text(item, "expect_error", "") if expect else "",
            )
        )
    return tuple(found)


def _checks(items: object) -> tuple[dict, ...]:
    if not isinstance(items, list) or not items:
        raise LevelError("A level needs at least one check.")
    for check in items:
        if check.get("type") not in CHECK_TYPES:
            raise LevelError(f"A check's type must be one of {', '.join(CHECK_TYPES)}.")
        if check["type"] == "catches":
            _text(check, "says")
            if not parse_files(check.get("files")):
                raise LevelError("A 'catches' check needs a broken version of a file.")
    return tuple(items)


def _feedback(items: object) -> tuple[dict, ...]:
    if not isinstance(items, list):
        raise LevelError("feedback must be a list.")
    for item in items:
        _text(item, "says")
        if not any(key in item for key in ("error", "test", "check")):
            raise LevelError("feedback needs one of: error, test or check.")
    return tuple(items)


def _visuals(items: object) -> tuple[Visual, ...]:
    if not isinstance(items, list):
        raise LevelError("visuals must be a list.")
    try:
        return tuple(visuals.parse(item) for item in items)
    except VisualError as exc:
        raise LevelError(str(exc)) from exc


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
        raise LevelError(f"{source}: the id must look like rust/moved-string.")
    try:
        explain = data.get("explain", {})
        needs = _words(data, "needs")
        if not all(_PROGRAM.fullmatch(name) for name in needs):
            raise LevelError("'needs' must be program names.")
        return Level(
            id=level_id,
            title=_text(data, "title"),
            chapter=_text(data, "chapter"),
            order=int(data.get("order", 0)),
            goal=_text(data, "goal"),
            brief=_text(data, "brief", ""),
            open_file=safe_relative(data.get("open", "src/lib.rs")),
            book=_text(data, "book", ""),
            teaches=_words(data, "teaches"),
            revision=int(data.get("revision", 1)),
            start=parse_files(data.get("start", [])),
            hidden=parse_files(data.get("hidden", [])),
            checks=_checks(data.get("checks")),
            feedback=_feedback(data.get("feedback", [])),
            hints=_words(data.get("hints", {}), "steps"),
            solutions=_attempts(data.get("solutions", []), False),
            not_solutions=_attempts(data.get("not_solutions", []), True),
            what_changed=_text(explain, "what_changed", ""),
            bites=_text(explain, "bites", ""),
            real_world=_text(explain, "real_world", ""),
            simplified=_text(explain, "simplified", ""),
            links=_words(data, "links"),
            visuals=_visuals(data.get("visuals", [])),
            start_error=_text(data, "start_error", ""),
            needs=needs,
        )
    except (LevelError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise LevelError(f"{source}: {exc}") from exc


def load_file(path: Path) -> Level:
    try:
        return parse(path.read_text(encoding="utf-8"), path.name)
    except (OSError, UnicodeError) as exc:
        raise LevelError(f"{path.name}: {exc}") from exc


def _steps(data: dict) -> dict:
    steps = {}
    for name, item in data.items():
        run = _words(item, "run")
        if not run:
            raise LevelError(f"The step {name} needs a 'run' command.")
        steps[name] = Step(
            run=run,
            diagnostics=_text(item, "diagnostics", "plain"),
            results=_text(item, "results", "exit"),
            programs=_words(item, "programs"),
            timeout=int(item.get("timeout", 60)),
        )
    return steps


def _errors(folder: Path) -> dict:
    file = folder / ERRORS_FILE
    if not file.is_file():
        return {}
    data = tomllib.loads(file.read_text(encoding="utf-8"))
    return {item["code"]: item for item in data.get("errors", [])}


def load_subject(folder: Path) -> Subject:
    file = folder / SUBJECT_FILE
    try:
        data = tomllib.loads(file.read_text(encoding="utf-8"))
        toolchain = data.get("toolchain", {})
        return Subject(
            name=folder.name,
            title=_text(data, "title"),
            about=_text(data, "about", ""),
            order=int(data.get("order", 100)),
            locate=_text(toolchain, "locate", "system"),
            programs=_words(toolchain, "programs"),
            env={str(key): str(value) for key, value in toolchain.get("env", {}).items()},
            install={str(key): str(value) for key, value in data.get("install", {}).items()},
            install_notes=_words(data, "install_notes"),
            steps=_steps(data.get("steps", {})),
            chapters=tuple(
                Chapter(item["id"], item["title"], item.get("link", ""))
                for item in data.get("chapters", [])
            ),
            template=parse_files(data.get("template", [])),
            error_link=_text(data, "error_link", ""),
            errors=_errors(folder),
        )
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise LevelError(f"{file.name}: {exc}") from exc
    except (LevelError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise LevelError(f"{folder.name}/{file.name}: {exc}") from exc


def _level_files(folder: Path) -> list[Path]:
    return sorted(path for path in folder.rglob("*.toml") if path.parent != folder)


@functools.cache
def _load_all(root: Path) -> tuple[tuple[Subject, ...], tuple[Level, ...]]:
    folders = sorted(path for path in root.iterdir() if (path / SUBJECT_FILE).is_file())
    subjects_found = sorted(map(load_subject, folders), key=lambda item: (item.order, item.name))
    found: list[Level] = []
    for subject in subjects_found:
        group = [load_file(path) for path in _level_files(root / subject.name)]
        chapters = [item.id for item in subject.chapters]
        for level in group:
            if level.subject != subject.name or level.chapter not in chapters:
                raise LevelError(f"{level.id}: its language or chapter isn't right.")
        found += sorted(group, key=lambda item: (chapters.index(item.chapter), item.order, item.id))
    return tuple(subjects_found), tuple(found)


def subjects() -> list[Subject]:
    return list(_load_all(LEVELS_DIR)[0])


def subject_info(name: str) -> Subject | None:
    return next((item for item in subjects() if item.name == name), None)


def subject_of(level: Level) -> Subject:
    found = subject_info(level.subject)
    if found is None:
        raise LevelError(f"{level.id}: there's no language called {level.subject}.")
    return found


def all_levels() -> list[Level]:
    """Every level, in the book's order."""
    return list(_load_all(LEVELS_DIR)[1])


def in_subject(subject: str) -> list[Level]:
    return [level for level in all_levels() if level.subject == subject]


def in_chapter(subject: str, chapter: str) -> list[Level]:
    return [level for level in in_subject(subject) if level.chapter == chapter]


def get(level_id: str) -> Level | None:
    return next((level for level in all_levels() if level.id == level_id), None)


def next_after(level: Level) -> Level | None:
    group = in_subject(level.subject)
    at = group.index(level)
    return group[at + 1] if at + 1 < len(group) else None


def position(level: Level) -> tuple[int, int]:
    group = in_subject(level.subject)
    return group.index(level) + 1, len(group)
