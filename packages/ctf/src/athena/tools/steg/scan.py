"""Finds media files in a path and analyses them, reading only."""

import os
import stat
import threading
from collections.abc import Iterator
from pathlib import Path

from athena.core.findings import Finding, only_child, scanned_inside, skipped_subfolders_in
from athena.core.sanitize import sanitize
from athena.tools.steg.media import Media, analyze, kind_of

MAX_FILES = 500
MAX_DEPTH = 8
MAX_READ_BYTES = 128 * 1024 * 1024
SKIPPED_FOLDERS = {".git", "__pycache__", "node_modules", ".venv", "venv"}


class StegError(Exception):
    """The path can't be analysed."""


def analyze_path(
    path: str,
    flag_prefix: str = "",
    cancel: threading.Event | None = None,
    recursive: bool = False,
    delegate: frozenset[str] = frozenset(),
) -> Iterator[Finding]:
    """For a folder, only the files directly in it are read unless recursive is set.

    delegate names checks the steg recipes are doing instead, like "flags".
    """
    root = Path(path.strip()).expanduser()
    if not root.exists() and not root.is_symlink():
        raise StegError(f"Can't find {sanitize(str(root))}.")
    if root.is_symlink():
        raise StegError("That's a symbolic link, which Athena doesn't follow.")
    if root.is_file():
        results = list(_analyze_file(root, root.parent, flag_prefix, delegate))
        if not results:
            raise StegError("That isn't an image, audio or video file Athena recognises.")
        yield from results
        return
    if not root.is_dir():
        raise StegError(f"{sanitize(str(root))} isn't a file or folder.")
    if not recursive and (child := only_child(root)):
        recursive = True
        yield scanned_inside(child)
    count = 0
    for folder, subfolders, files in os.walk(root, followlinks=False, onerror=lambda _error: None):
        depth = len(Path(folder).relative_to(root).parts)
        kept = [
            name for name in sorted(subfolders) if name not in SKIPPED_FOLDERS and depth < MAX_DEPTH
        ]
        if not recursive:
            if kept:
                yield skipped_subfolders_in(Path(folder), kept)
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
                    "stego",
                    f"Stopped after {MAX_FILES} files",
                    "Analyse a smaller folder for the rest.",
                )
                return
            yield from _analyze_file(Path(folder) / name, root, flag_prefix, delegate)


def _analyze_file(
    path: Path, root: Path, prefix: str, delegate: frozenset[str] = frozenset()
) -> Iterator[Finding]:
    relative = sanitize(str(path.relative_to(root)))
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            return
        with path.open("rb") as file:
            data = file.read(MAX_READ_BYTES)
    except OSError as exc:
        yield Finding(relative, "warning", "stego", "Couldn't read this", sanitize(str(exc)))
        return
    kind = kind_of(data)
    if kind is None:
        return
    if info.st_size > len(data):
        yield Finding(
            relative,
            "warning",
            "stego",
            "Only the start of this was read",
            f"It's {info.st_size} bytes, and Athena reads up to {MAX_READ_BYTES}.",
        )
    media = Media(str(path.absolute()), relative, data, info.st_size, prefix, delegate)
    yield from analyze(media, kind)
