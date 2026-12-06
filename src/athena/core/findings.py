"""What file analysis produces, shared by the tools that read challenge files."""

from dataclasses import asdict, dataclass, field
from shutil import which
from typing import Literal

Kind = Literal["flag", "clue", "tip", "summary", "warning"]
KIND_ORDER = {"summary": 0, "flag": 1, "clue": 2, "warning": 3, "tip": 4}
KIND_LABELS = {
    "summary": "overview",
    "flag": "flag?",
    "clue": "clue",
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


def command_is_available(command: str) -> bool:
    words = command.split()
    return bool(words) and which(words[0]) is not None
