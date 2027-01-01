"""Where libraries live, and reading and writing their files without being led elsewhere."""

import hashlib
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path

from athena.core import settings

from . import format as fmt

MAX_ENTRY_BYTES = 64 * 1024
MAX_ENTRIES = 50_000
MAX_EVENT_BYTES = 4 * 1024 * 1024
ATTRIBUTES = b"* text=auto eol=lf\n"
PROJECT_FOLDER = (".athena", "library")
_NODE = re.compile(r"[0-9a-f]{8,32}")


class Rejected(ValueError):
    """A file Athena won't read or write, with why."""


@dataclass(frozen=True)
class Library:
    scope: str  # personal or project
    root: Path
    repo: Path | None = None  # The project it's about, if any.
    external: bool = False  # A project library kept outside the project.


def state_folder() -> Path:
    folder = settings.state_dir() / "library"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return folder


def personal() -> Library:
    return Library("personal", settings.data_dir() / "library" / "personal")


def find_repo(start: Path) -> Path | None:
    """The nearest folder upwards that's a repository or holds a project library.

    Only names are looked at, so nothing in the repository runs.
    """
    folder = Path(os.path.realpath(start))
    for candidate in (folder, *folder.parents):
        if os.path.lexists(candidate / ".git") or os.path.isdir(
            candidate.joinpath(*PROJECT_FOLDER)
        ):
            return candidate
    return None


def _worktree_record(repo: Path) -> Path | None:
    """Where the `.git` file of this folder says Git keeps its worktree's record. Unchecked."""
    try:
        text = (repo / ".git").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    _word, separator, target = text.partition("gitdir:")
    return (repo / target.strip()).resolve() if separator and target.strip() else None


def main_repo(repo: Path) -> Path:
    """The main repository of a linked worktree, so every worktree shares its library and trust.

    A `.git` file can name any folder, so the main repository must point back: its own record
    of the worktree has to name this folder's `.git` file. Otherwise the folder is its own.
    """
    if not (repo / ".git").is_file():
        return repo
    record = _worktree_record(repo)
    if record is None or record.parent.name != "worktrees" or record.parent.parent.name != ".git":
        return repo
    main = record.parent.parent.parent
    try:
        back = (record / "gitdir").read_text(encoding="utf-8", errors="replace").strip()
        points_back = (record / back).resolve() == (repo / ".git").resolve()
    except OSError:
        return repo
    return main if points_back and main.is_dir() else repo


def repo_label(repo: Path) -> str:
    """The name a personal note made in this repository is tagged with, so it counts for less
    in another repository. A worktree gives its main repository's name."""
    name = re.sub(r"[^a-z0-9._-]+", "-", main_repo(repo).name.lower()).strip("-")
    return name[:60] or "repo"


def in_repo(repo: Path) -> Library:
    repo = main_repo(repo)
    return Library("project", repo.joinpath(*PROJECT_FOLDER), repo)


def external_root(repo: Path, identity: str) -> Path:
    shared = os.path.realpath(main_repo(repo))
    digest = hashlib.sha256(f"{shared}\0{identity}".encode()).hexdigest()[:16]
    return settings.data_dir() / "library" / "projects" / digest


def external(repo: Path, identity: str) -> Library:
    root = external_root(repo, identity)
    # Made before the repository had a commit: keep using it.
    if identity and not root.is_dir() and external_root(repo, "").is_dir():
        root = external_root(repo, "")
    return Library("project", root, repo, external=True)


def check_root(library: Library) -> None:
    """A project's .athena must not be a link that leads out of the project."""
    if library.repo and not library.external:
        if not library.root.resolve().is_relative_to(library.repo.resolve()):
            raise Rejected("the project library links outside its project")


def init(library: Library) -> None:
    check_root(library)
    library.root.mkdir(parents=True, exist_ok=True, mode=0o700 if not library.repo else 0o777)
    if library.scope == "personal" or library.external:
        library.root.chmod(0o700)
    if not os.path.lexists(library.root / ".gitattributes"):
        create(library, Path(".gitattributes"), ATTRIBUTES)


def _inside(library: Library, path: Path) -> None:
    check_root(library)
    if not path.resolve().is_relative_to(library.root.resolve()):
        raise Rejected("it leads outside the library")


def read(library: Library, relpath: str, limit: int = MAX_ENTRY_BYTES) -> bytes:
    path = library.root / relpath
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        if path.is_symlink():
            raise Rejected("it's a symbolic link")
        _inside(library, path)
        with os.fdopen(os.open(path, flags), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise Rejected("it isn't a regular file")
            data = source.read(limit + 1)
    except OSError as exc:
        raise Rejected(f"couldn't read it: {exc.strerror}") from exc
    if len(data) > limit:
        raise Rejected(f"it's over {limit // 1024} KiB")
    return data


def create(library: Library, relative: Path, data: bytes) -> Path:
    """A new file. Never over an existing one, and never through a link."""
    path = library.root / relative
    _inside(library, path)
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    mode = 0o600 if library.scope == "personal" or library.external else 0o644
    with os.fdopen(os.open(path, flags, mode), "wb") as output:
        output.write(data)
    return path


def append_line(path: Path, data: dict, mode: int = 0o600) -> None:
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, mode), "a", encoding="utf-8") as output:
        output.write(json.dumps(data, ensure_ascii=False, sort_keys=True) + "\n")


def read_lines(path: Path) -> list[dict]:
    """The records in one of Athena's own JSONL files. Missing or damaged lines are left out."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return json_lines(text)


def json_lines(text: str) -> list[dict]:
    found = []
    for line in text.splitlines():
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(data, dict):
            found.append(data)
    return found


def node_id() -> str:
    """A random name for this machine, so two machines never write to the same events file."""
    file = state_folder() / "node_id"
    try:
        found = file.read_text().strip()
        if _NODE.fullmatch(found):
            return found
    except OSError:
        pass
    found = secrets.token_hex(6)
    file.write_text(found + "\n")
    return found


def append_event(library: Library, record: dict, trust_signature: bool = False) -> None:
    init(library)
    month = "trust" if trust_signature else fmt.now().strftime("%Y-%m")
    path = library.root / "events" / f"{month}--{node_id()}.jsonl"
    _inside(library, path)
    path.parent.mkdir(parents=True, exist_ok=True)
    append_line(path, record, 0o600 if library.scope == "personal" or library.external else 0o644)


def entry_path(entry: fmt.Entry) -> Path:
    slug = re.sub(r"[^a-z0-9]+", "-", entry.title.lower()).strip("-")[:40].strip("-") or "entry"
    name = f"{entry.created_at[:7]}-{slug}--{entry.id}.md"
    return Path("entries", f"{entry.kind}s", name)


def entry_files(library: Library, kinds: tuple[str, ...] = fmt.KINDS):
    """Each entry file's relative path with its size and time, without following links."""
    for kind in kinds:
        folder = library.root / "entries" / f"{kind}s"
        try:
            with os.scandir(folder) as found:
                items = sorted(found, key=lambda item: item.name)
        except OSError:
            continue
        for item in items:
            if item.name.endswith(".md"):
                yield f"entries/{kind}s/{item.name}", item.stat(follow_symlinks=False)


def entry_names(library: Library, kind: str) -> list[str] | None:
    """The entry files of one kind, by relative path, without reading or statting any. None if
    the folder can't be listed."""
    try:
        with os.scandir(library.root / "entries" / f"{kind}s") as found:
            return [f"entries/{kind}s/{item.name}" for item in found if item.name.endswith(".md")]
    except OSError:
        return None


def stat_entry(library: Library, relpath: str) -> os.stat_result | None:
    try:
        return os.stat(library.root / relpath, follow_symlinks=False)
    except OSError:
        return None


def event_files(library: Library):
    try:
        with os.scandir(library.root / "events") as found:
            items = sorted(found, key=lambda item: item.name)
    except OSError:
        return
    for item in items:
        if item.name.endswith(".jsonl"):
            yield f"events/{item.name}", item.stat(follow_symlinks=False)
