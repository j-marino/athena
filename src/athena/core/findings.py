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


def skipped_subfolders(count: int) -> Finding:
    """Shared by every scan, so the same tip from several of them is shown once."""
    noun = "subfolder wasn't" if count == 1 else "subfolders weren't"
    return Finding(
        "",
        "tip",
        "misc",
        f"{count} {noun}{_SKIPPED_TITLE}",
        "Only the files directly in this folder were scanned. Turn on Recursive (R) in the TUI, "
        "or add --recursive on the command line, to scan inside subfolders too.",
    )


def is_skipped_subfolders(finding: Finding) -> bool:
    return (
        finding.kind == "tip"
        and not finding.path
        and finding.title.endswith(_SKIPPED_TITLE)
        and "subfolder" in finding.title
    )


def command_is_available(command: str) -> bool:
    words = command.split()
    return bool(words) and which(words[0]) is not None
