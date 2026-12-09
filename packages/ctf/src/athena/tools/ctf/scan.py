"""Walks a file or folder and analyses what it finds, reading only."""

import os
import stat
import threading
from collections.abc import Iterator
from pathlib import Path, PurePath

from athena.core.findings import only_child, scanned_inside, skipped_subfolders_in
from athena.core.sanitize import sanitize
from athena.domains.ctf.flags import DELEGATE_MIN_BYTES, find_flags
from athena.tools.ctf import brief, bytecode, deeper, git_history, reversing, rsa
from athena.tools.ctf.analyzers import ANALYZERS, RSA_VALUES, FileContext, embedded_data
from athena.tools.ctf.findings import Finding, summarise
from athena.tools.ctf.identify import identify, source_language

MAX_FILES = 2000
MAX_DEPTH = 8
MAX_READ_BYTES = 32 * 1024 * 1024
SKIPPED_FOLDERS = {"__pycache__", "node_modules", ".venv", "venv"}
INTERESTING_NAMES = {
    "dockerfile": (
        "web",
        "Docker setup",
        "It shows how the service runs and where the flag lives.",
    ),
    "docker-compose.yml": (
        "web",
        "Docker Compose setup",
        "It shows the services, ports and any flag values.",
    ),
    ".env": ("web", "Environment file", "These often contain secrets."),
    "robots.txt": ("web", "robots.txt", "Paths listed here are often worth visiting."),
    "id_rsa": ("crypto", "SSH private key", "See what it logs in to. It may need a passphrase."),
    "libc.so.6": (
        "pwn",
        "A libc is provided",
        "This suggests a ret2libc attack against this exact version.",
    ),
}


class ScanError(Exception):
    """The path can't be analysed."""


def analyze_path(
    path: str,
    flag_prefix: str = "",
    cancel: threading.Event | None = None,
    recursive: bool = False,
    delegate: frozenset[str] = frozenset(),
    sandboxed: bool = False,
) -> Iterator[Finding]:
    """Yield findings as files are read, finishing with an overview. Nothing is ever run.

    With sandboxed, it also runs a few tools in the sandbox, like recipes do: git to read a
    repository's history, objdump to find a program's check, and Python's dis for bytecode.

    For a folder, only the files directly in it are read unless recursive is set. delegate
    names checks the CTF recipes are doing instead, like "flags".
    """
    root = Path(path.strip()).expanduser()
    if not root.exists() and not root.is_symlink():
        raise ScanError(f"Can't find {sanitize(str(root))}.")
    seen: list[Finding] = []
    described = brief.read(root)
    for finding in brief.findings(described, flag_prefix):
        seen.append(finding)
        yield finding
    flag_prefix = flag_prefix or described.prefix
    if root.is_dir() and not recursive and (child := only_child(root)):
        recursive = True
        yield scanned_inside(child)
    for finding in _walk(root, flag_prefix, cancel, recursive, delegate, sandboxed):
        seen.append(finding)
        yield finding
    if not (cancel and cancel.is_set()):
        yield from summarise(seen)


def _walk(
    root: Path,
    prefix: str,
    cancel: threading.Event | None,
    recursive: bool,
    delegate: frozenset[str] = frozenset(),
    sandboxed: bool = False,
) -> Iterator[Finding]:
    if root.is_symlink() or root.is_file():
        yield from _analyze_entry(root, root.parent, prefix, delegate, sandboxed)
        return
    if not root.is_dir():
        raise ScanError(f"{sanitize(str(root))} isn't a file or folder.")
    count = 0
    for folder, subfolders, files in os.walk(root, followlinks=False, onerror=lambda _error: None):
        current = Path(folder)
        depth = len(current.relative_to(root).parts)
        kept = []
        for name in sorted(subfolders):
            if name == ".git":
                yield _git_finding(current / name, root)
                git_path = sanitize(str((current / name).relative_to(root)))
                if sandboxed:
                    yield from git_history.read(current, git_path, prefix)
            elif name not in SKIPPED_FOLDERS and depth < MAX_DEPTH:
                kept.append(name)
        if not recursive:
            if kept:
                yield skipped_subfolders_in(current, kept)
            kept = []
        subfolders[:] = kept
        for name in sorted(files):
            if cancel and cancel.is_set():
                return
            count += 1
            if count > MAX_FILES:
                yield Finding(
                    "",
                    "warning",
                    "misc",
                    f"Stopped after {MAX_FILES} files",
                    "Analyse a smaller folder for the rest.",
                )
                return
            yield from _analyze_entry(current / name, root, prefix, delegate, sandboxed)


def _git_finding(path: Path, root: Path) -> Finding:
    folder = sanitize(str(path.parent))
    return Finding(
        sanitize(str(path.relative_to(root))),
        "clue",
        "forensics",
        "Contains a git repository",
        "Past commits often hold deleted secrets. A challenge's git config can run commands, "
        "so use a copy in a VM if you don't trust it.",
        (f"git -C '{folder}' log --all --oneline", f"git -C '{folder}' stash list"),
    )


def _analyze_entry(
    path: Path,
    root: Path,
    prefix: str,
    delegate: frozenset[str] = frozenset(),
    sandboxed: bool = False,
) -> Iterator[Finding]:
    relative = sanitize(str(path.relative_to(root)))
    try:
        info = os.lstat(path)
    except OSError as exc:
        yield Finding(relative, "warning", "misc", "Couldn't read this", sanitize(str(exc)))
        return
    if stat.S_ISLNK(info.st_mode):
        target = sanitize(os.readlink(path))
        yield Finding(
            relative, "clue", "misc", f"Symbolic link to {target}", "Athena doesn't follow links."
        )
        return
    if not stat.S_ISREG(info.st_mode):
        return
    if info.st_size == 0:
        return
    try:
        with path.open("rb") as file:
            data = file.read(MAX_READ_BYTES)
    except OSError as exc:
        yield Finding(relative, "warning", "misc", "Couldn't read this", sanitize(str(exc)))
        return
    yield from _analyze_data(path, relative, data, info.st_size, prefix, delegate, 0, sandboxed)


def _analyze_data(
    path: Path,
    relative: str,
    data: bytes,
    size: int,
    prefix: str,
    delegate: frozenset[str] = frozenset(),
    depth: int = 0,
    sandboxed: bool = False,
) -> Iterator[Finding]:
    kind = identify(path.name, data)
    language = source_language(path.name)
    context = FileContext(str(path.absolute()), relative, data, kind, language)
    # The flags recipe searches large files far faster, outside Python.
    recipe_does_it = "flags" in delegate and len(data) >= DELEGATE_MIN_BYTES
    hits = [] if recipe_does_it else find_flags(data, prefix, source_code=language is not None)
    for hit in hits:
        yield Finding(
            relative,
            "flag",
            "misc",
            sanitize(hit.value),
            f"Found as {hit.how}. Check it before submitting.",
        )
    named = INTERESTING_NAMES.get(path.name.casefold())
    if named:
        yield Finding(relative, "clue", named[0], named[1], named[2])
    if size > len(data):
        yield Finding(
            relative,
            "warning",
            "misc",
            "Only the start of this was read",
            f"It's {size} bytes, and Athena reads up to {MAX_READ_BYTES}.",
        )
    if kind not in ("text",):
        yield from embedded_data(context)
    yield from ANALYZERS[kind](context)
    yield from deeper.extension_mismatch(path, relative, kind, data)
    if kind == "text":
        yield from deeper.layered_text(relative, data, prefix)
        text = data[: 1024 * 1024].decode("utf-8", "replace")
        if RSA_VALUES.search(text):
            for found_kind, title, detail, rule in rsa.analyse(text, prefix):
                yield Finding(relative, found_kind, "crypto", title, detail, rule=rule)

    def inside(member: PurePath, inner: str, content: bytes, member_size: int):
        return _analyze_data(
            Path(member.name or "member"), inner, content, member_size, prefix, delegate, depth + 1
        )

    if kind == "elf" and depth == 0 and sandboxed:
        yield from reversing.analyse(path, relative, data, prefix)
    if kind == "pyc" and depth == 0 and sandboxed:
        yield from bytecode.analyse(path, relative, prefix)
    if kind in ("zip", "tar", "gzip", "bzip2", "xz"):
        yield from deeper.archive_members(path, relative, kind, data, inside, depth + 1)
