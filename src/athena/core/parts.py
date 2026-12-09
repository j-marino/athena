"""The separately installable parts of Athena, like CTF or games.

A part says what it owns in a small `PART` in `athena/parts/<name>/__init__.py`. Its data is found
by convention: a `lessons.json` or `flag_notes.json` in the part's folder is simply merged in, so
adding a part or a lesson needs no change to the shell.

`data/parts.json` lists Athena's own parts, so that a command can say which part it needs when that
part isn't installed, instead of failing with "no such command".
"""

import functools
import importlib
import json
import pkgutil
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

PARTS_PACKAGE = "athena.parts"
CATALOGUE_FILE = Path(__file__).resolve().parent.parent / "data" / "parts.json"
# Raised when Part changes in a way an older part couldn't work with.
PART_API = 1


@dataclass(frozen=True)
class Part:
    name: str  # Must match its folder. Also the name you install it by.
    title: str
    summary: str
    root: Path  # The folder its data files are found in.
    api: int = PART_API
    requires: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    # Top-level commands it adds, like writeup, and lines for the main help.
    commands: tuple[str, ...] = ()
    help: str = ""
    # What it supplies to the shared engine: a kind of provider, and the module that does it.
    # They're only imported when first used, so an unused part costs nothing.
    provides: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class PartDiscovery:
    parts: list[Part] = field(default_factory=list)
    # Maps a part's folder name to why it couldn't load.
    failures: dict[str, str] = field(default_factory=dict)

    def get(self, name: str) -> Part | None:
        return next((part for part in self.parts if part.name == name), None)


def discover_parts(package_name: str = PARTS_PACKAGE) -> PartDiscovery:
    """Load each part's small description. One failing doesn't affect the others."""
    package = importlib.import_module(package_name)
    result = PartDiscovery()
    for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda item: item.name):
        if not info.ispkg or info.name.startswith("_"):
            continue
        try:
            result.parts.append(_load(package_name, info.name))
        # A part can fail in any way while importing, such as one left over from an old install.
        except Exception as exc:
            result.failures[info.name] = f"{type(exc).__name__}: {exc}"
    return result


def _load(package_name: str, folder: str) -> Part:
    part = getattr(importlib.import_module(f"{package_name}.{folder}"), "PART", None)
    if not isinstance(part, Part):
        raise TypeError("the package must define PART = Part(...)")
    if part.name != folder:
        raise ValueError(f"PART.name is {part.name!r} but the folder is {folder!r}")
    if part.api != PART_API:
        raise ValueError(
            f"it was made for an older or newer Athena (part API {part.api}, this is {PART_API})"
        )
    return part


@functools.cache
def installed() -> PartDiscovery:
    return discover_parts()


def providers(kind: str) -> list:
    """The modules every installed part supplies for this, like "assist" handlers."""
    return [
        importlib.import_module(part.provides[kind])
        for part in installed().parts
        if kind in part.provides
    ]


def providers_by_part(kind: str) -> list[tuple[str, object]]:
    """Like providers, with the name of the part each module comes from."""
    return [
        (part.name, importlib.import_module(part.provides[kind]))
        for part in installed().parts
        if kind in part.provides
    ]


def provider(kind: str):
    """The module that supplies this, or None when no installed part does."""
    found = providers(kind)
    return found[0] if found else None


def data_files(name: str) -> list[Path]:
    """A data file of this name from every installed part, in a fixed order."""
    found = (part.root / name for part in installed().parts)
    return [path for path in found if path.is_file()]


@functools.cache
def catalogue() -> dict[str, dict]:
    """Athena's own parts, installed or not. It's only ever read."""
    try:
        data = json.loads(CATALOGUE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data.get("parts", {}) if isinstance(data, dict) else {}


def sidebar_groups() -> dict[str, tuple[str, tuple[str, ...]]]:
    """Sidebar headings that hold several parts, like Dev games for games and Rust practice.

    Each maps a heading's name to its title and the parts under it, in order. It's only ever read.
    """
    try:
        data = json.loads(CATALOGUE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    raw = data.get("sidebar_groups", {}) if isinstance(data, dict) else {}
    found = {}
    for name, entry in raw.items() if isinstance(raw, dict) else ():
        if not isinstance(entry, dict):
            continue
        title, members = entry.get("title"), entry.get("parts")
        if isinstance(title, str) and isinstance(members, list):
            found[name] = (title, tuple(member for member in members if isinstance(member, str)))
    return found


def missing_part_for(command: str) -> str | None:
    """Which part to install for this command, or None if that's not what's wrong."""
    available = {word for part in installed().parts for word in (*part.tools, *part.commands)}
    if command in available:
        return None
    for name, entry in catalogue().items():
        if command in (*entry.get("tools", []), *entry.get("commands", [])):
            return name
    return None


def not_installed_message(part: str) -> str:
    title = catalogue().get(part, {}).get("title", part)
    return f"{title} isn't installed. To add it: athena install {part}"


def absent() -> list[str]:
    """Titles of Athena's parts that aren't installed."""
    here = {part.name for part in installed().parts}
    return [entry["title"] for name, entry in catalogue().items() if name not in here]
