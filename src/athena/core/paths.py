"""Path completion, like Tab in a terminal. This only lists folder names."""

import os
from dataclasses import dataclass

MAX_ENTRIES = 5000
MAX_MATCHES = 200


@dataclass(frozen=True)
class PathCompletion:
    matches: tuple[str, ...] = ()
    # The longest text that every match starts with.
    common: str = ""
    truncated: bool = False


def match_label(match: str) -> str:
    """The short name to list for a match, as a terminal does."""
    trimmed = match.rstrip(os.sep)
    return os.path.basename(trimmed) + (os.sep if match.endswith(os.sep) else "") or match


def complete_path(text: str) -> PathCompletion:
    if text == "~":
        return PathCompletion(("~/",), "~/")
    head, prefix = os.path.split(text)
    if head and not head.endswith(os.sep):
        head += os.sep
    names = _names_in(os.path.expanduser(head) if head else os.curdir, prefix)
    matches = tuple(head + name for name in names)
    if not matches:
        return PathCompletion()
    return PathCompletion(matches[:MAX_MATCHES], _shared_start(matches), len(matches) > MAX_MATCHES)


def _shared_start(values: tuple[str, ...]) -> str:
    first, last = min(values), max(values)
    length = 0
    while length < len(first) and first[length] == last[length]:
        length += 1
    return first[:length]


def _names_in(folder: str, prefix: str) -> list[str]:
    names: list[str] = []
    try:
        with os.scandir(folder) as entries:
            for index, entry in enumerate(entries):
                if index >= MAX_ENTRIES:
                    break
                if _hidden(entry.name, prefix) or not entry.name.startswith(prefix):
                    continue
                # Names with control characters couldn't be shown or typed safely.
                if any(ord(char) < 32 or ord(char) == 127 for char in entry.name):
                    continue
                names.append(entry.name + (os.sep if _is_dir(entry) else ""))
    except OSError:
        return []
    return sorted(names, key=str.casefold)


def _hidden(name: str, prefix: str) -> bool:
    return name.startswith(".") and not prefix.startswith(".")


def _is_dir(entry: os.DirEntry) -> bool:
    try:
        return entry.is_dir()
    except OSError:
        return False
