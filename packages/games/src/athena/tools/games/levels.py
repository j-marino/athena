"""Reads levels. A level is plain data, so adding one means adding a file.

Athena's own levels ship with it. Yours go in ~/.config/athena/games/<subject>/, where a new folder
is a new subject and a level with the same id as one of Athena's replaces it. Nothing in a level
runs on your system: it's checked here, and only its setup and checks run, in the sandbox.
"""

import functools
import re
import shutil
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from athena.core import settings
from athena.tools.games import checks

LEVELS_DIR = Path(__file__).resolve().parent / "levels"
FORMAT = 1
MAX_TEXT = 4000
MAX_SCRIPT = 16000
MAX_FILE_BYTES = 256 * 1024
MAX_FILES = 200
MAX_LEVELS_OF_YOURS = 500
SUBJECT_FILE = "subject.toml"
BACKENDS = ("workspace", "netlab", "container", "cluster", "read")
# These have live things running in them, which only a helper inside the lab can see.
LIVE_BACKENDS = ("netlab", "container", "cluster")
# These reach outside the sandbox or run downloaded programs, so only Athena's own levels may.
FIRST_PARTY_BACKENDS = ("container", "cluster")
MAX_LINKS = 5
# Where a level's programs are looked for, which is the sandbox's PATH and not your own.
LAB_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
_LEVEL_ID = re.compile(r"[a-z0-9-]{1,40}/[a-z0-9-]{1,60}")
_PROGRAM = re.compile(r"[A-Za-z0-9._+-]{1,60}")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_LINK = re.compile(r"https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?")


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
    backend: str = "workspace"
    boot: str = ""
    seed: str = ""
    chapter: str = ""
    yours: bool = False
    links: tuple[tuple[str, str], ...] = ()
    wrong_answer: str = ""
    checkpoint: bool = False
    choices: tuple[str, ...] = ()

    @property
    def subject(self) -> str:
        return self.id.split("/", 1)[0]

    @property
    def name(self) -> str:
        return self.id.split("/", 1)[1]

    @property
    def workdir(self) -> str:
        return "/lab" if self.cwd == "." else f"/lab/{self.cwd}"

    @property
    def wants_answer(self) -> bool:
        return checks.uses_answer(self.checks)

    @property
    def is_live(self) -> bool:
        return self.backend in LIVE_BACKENDS


@dataclass(frozen=True)
class Subject:
    name: str
    title: str
    order: int = 100
    about: str = ""
    install: dict = field(default_factory=dict)
    note: str = ""
    yours: bool = False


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


def _solutions(items: object, expect: bool) -> tuple[dict, ...]:
    if not isinstance(items, list):
        raise LevelError("Solutions must be a list.")
    for item in items:
        run = item.get("run") if isinstance(item, dict) else None
        if not isinstance(run, list) or not run or not all(isinstance(r, str) for r in run):
            raise LevelError("Each solution needs a 'run' list of commands.")
        if any(_CONTROL.search(command) for command in run):
            raise LevelError("A solution's commands can't have control characters.")
        _text(item, "why")
        if expect:
            _text(item, "expect_says", "")
    return tuple(items)


def _hints(data: dict) -> tuple[str, ...]:
    hints = data.get("hints", {}).get("steps", [])
    if not isinstance(hints, list) or not all(isinstance(hint, str) for hint in hints):
        raise LevelError("hints.steps must be a list of text.")
    if any(len(hint) > MAX_TEXT or _CONTROL.search(hint) for hint in hints):
        raise LevelError(f"A hint must be plain text of up to {MAX_TEXT} characters.")
    return tuple(hints)


def _needs(data: dict) -> tuple[str, ...]:
    needs = data.get("needs", [])
    if not isinstance(needs, list) or not all(
        isinstance(name, str) and _PROGRAM.fullmatch(name) for name in needs
    ):
        raise LevelError("'needs' must be a list of program names.")
    return tuple(needs)


def _files(setup: dict) -> tuple[tuple[str, str], ...]:
    items = setup.get("files", [])
    if not isinstance(items, list) or len(items) > MAX_FILES:
        raise LevelError(f"A level can have up to {MAX_FILES} setup files.")
    return tuple((safe_relative(item.get("path")), _text(item, "text")) for item in items)


def _links(explain: dict) -> tuple[tuple[str, str], ...]:
    """Free reading on what a level taught. They're only ever shown, as plain https addresses."""
    items = explain.get("links", [])
    if not isinstance(items, list) or len(items) > MAX_LINKS:
        raise LevelError(f"explain.links must be a list of up to {MAX_LINKS}.")
    found = []
    for item in items:
        if not isinstance(item, dict) or not _LINK.fullmatch(str(item.get("url", ""))):
            raise LevelError(f"A link needs a title and an https url: {item!r}")
        found.append((_text(item, "title", limit=200), item["url"]))
    return tuple(found)


def _choices(data: dict) -> tuple[str, ...]:
    items = data.get("choices", [])
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise LevelError("'choices' must be a list of text.")
    if any(len(item) > MAX_TEXT or _CONTROL.search(item) for item in items):
        raise LevelError("A choice must be plain text.")
    return tuple(items)


def _validate_read_level(level_checks: tuple, setup: dict) -> None:
    """A read level runs nothing at all, so it can't have anything that would need to run."""
    if setup:
        raise LevelError('A level with backend = "read" has no setup: it runs nothing.')
    if any(checks.needs_sandbox(check) for check in level_checks):
        raise LevelError('A level with backend = "read" can only use answer.matches checks.')


def _validate_checks(level_checks: tuple, feedback: tuple, backend: str) -> None:
    for check in level_checks:
        checks.validate(check)
    for item in feedback:
        _text(item, "says")
        checks.validate(item["when"])
        if "unless" in item:
            checks.validate(item["unless"])
    conditions = [*level_checks, *(item["when"] for item in feedback)]
    conditions += [item["unless"] for item in feedback if "unless" in item]
    if backend not in LIVE_BACKENDS and any(checks.uses_live(check) for check in conditions):
        raise LevelError(f"Live checks need a backend with a running lab: {LIVE_BACKENDS}.")


def parse(text: str, source: str = "", yours: bool = False) -> Level:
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
    backend = data.get("backend", "workspace")
    if backend not in BACKENDS:
        raise LevelError(f"{source}: the backend must be one of {', '.join(BACKENDS)}.")
    if yours and backend in FIRST_PARTY_BACKENDS:
        raise LevelError(f"{source}: only Athena's own levels can use the {backend} backend.")
    try:
        setup = data.get("setup", {})
        level_checks = tuple(data.get("checks", []))
        if not level_checks:
            raise LevelError("A level needs at least one check.")
        feedback = tuple(data.get("feedback", []))
        _validate_checks(level_checks, feedback, backend)
        explain = data.get("explain", {})
        if ("boot" in setup or "seed" in setup) and backend not in LIVE_BACKENDS:
            raise LevelError(f"Only these backends can have live scripts: {LIVE_BACKENDS}.")
        if backend == "read":
            _validate_read_level(level_checks, setup)
        return Level(
            id=level_id,
            title=_text(data, "title"),
            order=int(data.get("order", 0)),
            goal=_text(data, "goal"),
            brief=_text(data, "brief", ""),
            needs=_needs(data),
            teaches=tuple(str(item) for item in data.get("teaches", [])),
            revision=int(data.get("revision", 1)),
            cwd=safe_relative(setup.get("cwd", ".")),
            files=_files(setup),
            script=_text(setup, "script", "", MAX_SCRIPT),
            checks=level_checks,
            feedback=feedback,
            hints=_hints(data),
            solutions=_solutions(data.get("solutions", []), False),
            not_solutions=_solutions(data.get("not_solutions", []), True),
            what_changed=_text(explain, "what_changed", ""),
            bites=_text(explain, "bites", ""),
            backend=backend,
            boot=_text(setup, "boot", "", MAX_SCRIPT),
            seed=_text(setup, "seed", "", MAX_SCRIPT),
            chapter=_text(data, "chapter", ""),
            yours=yours,
            links=_links(explain),
            wrong_answer=_text(data, "wrong_answer", ""),
            checkpoint=data.get("checkpoint", False) is True,
            choices=_choices(data),
        )
    except (checks.CheckError, LevelError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise LevelError(f"{source}: {exc}") from exc


def load_file(path: Path, yours: bool = False) -> Level:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise LevelError(f"{path.name}: it's larger than {MAX_FILE_BYTES // 1024} KB.")
        # A level found anywhere else isn't Athena's own, however it reached this code.
        yours = yours or not path.resolve().is_relative_to(LEVELS_DIR)
        return parse(path.read_text(encoding="utf-8"), path.name, yours)
    except (OSError, UnicodeError) as exc:
        raise LevelError(f"{path.name}: {exc}") from exc


def valid_id(level_id: str) -> bool:
    return bool(_LEVEL_ID.fullmatch(level_id))


def user_dir() -> Path:
    return settings.config_dir() / "games"


def _level_files(folder: Path) -> list[Path]:
    return sorted(path for path in folder.rglob("*.toml") if path.name != SUBJECT_FILE)


def _load_subject(path: Path, yours: bool) -> Subject:
    """A subject's title and install commands. It's only a label, so a bad file never stops play."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        data = {}

    def plain(key: str) -> str:
        value = data.get(key, "")
        return value[:MAX_TEXT] if isinstance(value, str) and not _CONTROL.search(value) else ""

    install = data.get("install") if isinstance(data.get("install"), dict) else {}
    order = data.get("order", 100)
    return Subject(
        name=path.parent.name,
        title=plain("title") or path.parent.name.capitalize(),
        order=order if isinstance(order, int) else 100,
        about=plain("about"),
        install={str(k): str(v) for k, v in install.items() if not _CONTROL.search(f"{k}{v}")},
        note=plain("note"),
        yours=yours,
    )


@functools.cache
def _shipped() -> tuple[Level, ...]:
    return tuple(load_file(path) for path in _level_files(LEVELS_DIR))


@functools.cache
def _shipped_subjects() -> tuple[Subject, ...]:
    folders = sorted(path for path in LEVELS_DIR.iterdir() if path.is_dir())
    return tuple(_load_subject(folder / SUBJECT_FILE, False) for folder in folders)


def _load_yours(folder: Path) -> tuple[tuple[Level, ...], tuple[str, ...]]:
    """Your levels, and what's wrong with any that can't be used. A bad file stops nothing else."""
    found: list[Level] = []
    wrong: list[str] = []
    for path in _level_files(folder)[:MAX_LEVELS_OF_YOURS]:
        try:
            level = load_file(path, yours=True)
            if path.relative_to(folder).parts[0] != level.subject:
                raise LevelError(
                    f"{path.name}: its id starts with {level.subject}, "
                    f"so it belongs in a folder called {level.subject}."
                )
            found.append(level)
        except LevelError as exc:
            wrong.append(str(exc))
    return tuple(found), tuple(wrong)


_yours_cache: dict[tuple, tuple[tuple[Level, ...], tuple[str, ...]]] = {}


def _yours() -> tuple[tuple[Level, ...], tuple[str, ...]]:
    """Read again only when a file has changed, because a lab asks for levels often."""
    folder = user_dir()
    if not folder.is_dir():
        return (), ()
    try:
        stats = [(str(path), path.stat()) for path in _level_files(folder)]
    except OSError:
        return (), ()
    signature = (str(folder), *((name, s.st_mtime_ns, s.st_size) for name, s in stats))
    if signature not in _yours_cache:
        _yours_cache.clear()
        _yours_cache[signature] = _load_yours(folder)
    return _yours_cache[signature]


def problems_with_yours() -> list[str]:
    """Why any of your level files can't be used."""
    return list(_yours()[1])


def subjects() -> list[Subject]:
    """Every subject with levels, in the recommended order."""
    found = {item.name: item for item in _shipped_subjects()}
    for level in _yours()[0]:
        if level.subject not in found:
            found[level.subject] = _load_subject(user_dir() / level.subject / SUBJECT_FILE, True)
    return sorted(found.values(), key=lambda item: (item.order, item.name))


def subject_info(name: str) -> Subject | None:
    return next((item for item in subjects() if item.name == name), None)


def all_levels() -> list[Level]:
    """Every level in the recommended order. One of yours replaces one of Athena's with its id."""
    merged = {level.id: level for level in _shipped()}
    merged.update({level.id: level for level in _yours()[0]})
    order = {item.name: index for index, item in enumerate(subjects())}
    return sorted(
        merged.values(),
        key=lambda level: (order.get(level.subject, 999), level.subject, level.order, level.id),
    )


def in_subject(subject: str) -> list[Level]:
    return [level for level in all_levels() if level.subject == subject]


def get(level_id: str) -> Level | None:
    return next((level for level in all_levels() if level.id == level_id), None)


def _index(group: list[Level], level: Level) -> int:
    return next((index for index, item in enumerate(group) if item.id == level.id), 0)


def next_after(level: Level) -> Level | None:
    group = in_subject(level.subject)
    at = _index(group, level)
    return group[at + 1] if at + 1 < len(group) else None


def position(level: Level) -> tuple[int, int]:
    group = in_subject(level.subject)
    return _index(group, level) + 1, len(group)


def skipped_chapters(subject: str, done: dict) -> set[str]:
    """Chapters whose checkpoint is solved while earlier levels aren't: you skipped those by choice.

    Nothing is ever locked, so a person who knows the basics can go straight to the checkpoint.
    """
    group = in_subject(subject)
    found = set()
    for level in group:
        if level.checkpoint and level.id in done and level.chapter:
            others = [item for item in group if item.chapter == level.chapter]
            if any(item.id not in done for item in others):
                found.add(level.chapter)
    return found


def missing_programs(level: Level) -> list[str]:
    """What a level needs that this system doesn't have. Looked for where the sandbox looks."""
    if level.backend == "read":
        return []
    needed = [*level.needs, "bash", "setsid"]
    if level.backend == "netlab":
        needed += ["ip", "unshare", "nsenter"]
    if level.backend == "container":
        needed += ["podman", "newuidmap", "newgidmap", "systemd-run", "systemctl"]
    if level.backend == "cluster":
        needed += ["openssl"]
    return sorted({name for name in needed if shutil.which(name, path=LAB_PATH) is None})
