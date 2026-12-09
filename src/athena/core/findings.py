"""What file analysis produces, shared by the tools that read challenge files."""

import re
from dataclasses import asdict, dataclass, field
from shutil import which
from typing import Literal

Kind = Literal["flag", "clue", "output", "tip", "summary", "warning"]
KIND_ORDER = {"summary": 0, "flag": 1, "clue": 2, "output": 3, "warning": 4, "tip": 5}
KIND_LABELS = {
    "summary": "overview",
    "flag": "flag?",
    "clue": "clue",
    "output": "ran",
    "warning": "limit",
    "tip": "try",
}


@dataclass(frozen=True)
class Finding:
    path: str
    kind: Kind
    category: str
    title: str
    detail: str = ""
    commands: tuple[str, ...] = field(default_factory=tuple)
    # Files a recipe made, like a spectrogram or something it extracted, saved for you to open.
    files: tuple[str, ...] = field(default_factory=tuple)
    # A permanent id for what kind of finding this is, like ctf.file.wrong_type. Ranking keys on
    # it, so rewording a title changes nothing. Empty for findings that don't have one yet,
    # which are still matched by their title.
    rule: str = ""

    @property
    def order(self) -> tuple[int, str]:
        return KIND_ORDER[self.kind], self.path

    @property
    def key(self) -> tuple[str, str, str]:
        return self.path, self.kind, self.title

    def to_dict(self) -> dict:
        return asdict(self)


# What a rule id looks like: lowercase words joined by dots, like ctf.archive.encrypted.
RULE_ID = re.compile(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+){1,4}")


def valid_rule(value: object) -> bool:
    return isinstance(value, str) and len(value) <= 80 and bool(RULE_ID.fullmatch(value))


# Folders no scan goes into: version control, caches and installed dependencies.
SKIPPED_FOLDERS = frozenset({"__pycache__", "node_modules", ".venv", "venv"})
_SKIPPED_TITLE = " scanned"
SKIPPED_RULE = "athena.scan.skipped_subfolders"


def skipped_subfolders(count: int, names: list[str] | None = None, alone: bool = False) -> Finding:
    """Shared by every scan, so the same tip from several of them is shown once.

    alone means the folder has nothing much besides its subfolders, so they're surely the point.
    """
    noun = "subfolder wasn't" if count == 1 else "subfolders weren't"
    listed = ", ".join(f"{name}/" for name in (names or [])[:8])
    lead = (
        f"The challenge's files are inside {listed}. "
        if alone and listed
        else (f"Not scanned: {listed}. " if listed else "")
    )
    return Finding(
        "",
        "tip",
        "misc",
        f"{count} {noun}{_SKIPPED_TITLE}",
        "To scan inside them, add --recursive on the command line, or turn on Recursive (R) in "
        f"the TUI. {lead}Only the files directly in this folder were scanned.",
        rule=SKIPPED_RULE,
    )


def skipped_subfolders_in(folder, kept: list[str]) -> Finding:
    """The tip for a folder whose subfolders weren't scanned, naming them."""
    try:
        files = [
            entry.name
            for entry in folder.iterdir()
            if entry.is_file() and not entry.name.startswith(".")
        ]
    except OSError:
        files = []
    alone = all(name.casefold().startswith("readme") for name in files)
    return skipped_subfolders(len(kept), sorted(kept), alone)


_SKIP_NAMES = SKIPPED_FOLDERS | {".git"}


def only_child(folder) -> object | None:
    """The one subfolder of a folder that has nothing else to scan besides a README.

    Challenges are often shipped like that, with everything in one folder inside. Scanning only
    the top would find nothing, so the scans go into that folder even with Recursive off.
    """
    try:
        entries = [entry for entry in folder.iterdir() if not entry.name.startswith(".")]
    except (OSError, AttributeError):
        return None
    folders = [
        e for e in entries if e.is_dir() and not e.is_symlink() and e.name not in _SKIP_NAMES
    ]
    files = [e for e in entries if e.is_file()]
    if len(folders) != 1 or any(not f.name.casefold().startswith("readme") for f in files):
        return None
    return folders[0]


def scanned_inside(child) -> Finding:
    return Finding(
        "",
        "tip",
        "misc",
        f"Scanned inside {child.name}/",
        f"This folder only has a README besides {child.name}/, so that's where the challenge's "
        "files are. Athena scanned inside it even though Recursive is off.",
        rule="athena.scan.inside",
    )


def is_skipped_subfolders(finding: Finding) -> bool:
    if finding.rule:
        return finding.rule == SKIPPED_RULE
    # A progress file saved before rule ids has only the title to go on.
    return (
        finding.kind == "tip"
        and not finding.path
        and finding.title.endswith(_SKIPPED_TITLE)
        and "subfolder" in finding.title
    )


_SHELL_WORDS = {
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "echo",
    "cd",
    "export",
    "[",
    "[[",
    "{",
    "}",
    "set",
    "read",
}


def command_is_available(command: str) -> bool:
    """Whether a command's program is installed. Shell keywords and builtins always are."""
    words = command.split()
    if not words:
        return False
    return words[0] in _SHELL_WORDS or "=" in words[0] or which(words[0]) is not None
