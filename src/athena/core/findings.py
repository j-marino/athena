"""What file analysis produces, shared by the tools that read challenge files."""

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

    @property
    def order(self) -> tuple[int, str]:
        return KIND_ORDER[self.kind], self.path

    @property
    def key(self) -> tuple[str, str, str]:
        return self.path, self.kind, self.title

    def to_dict(self) -> dict:
        return asdict(self)


# Folders no scan goes into: version control, caches and installed dependencies.
SKIPPED_FOLDERS = frozenset({"__pycache__", "node_modules", ".venv", "venv"})
_SKIPPED_TITLE = " scanned"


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
        f"{lead}Only the files directly in this folder were scanned. Turn on Recursive (R) in "
        "the TUI, or add --recursive on the command line, to scan inside subfolders too.",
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


def is_skipped_subfolders(finding: Finding) -> bool:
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
