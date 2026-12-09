"""What the flags in a suggested command mean, so a suggestion also teaches.

The meanings are written by hand in `data/flag_notes.json`, per program, because a flag means
nothing without its program: -e extracts in binwalk, and sets the escape character in ssh. A flag
that isn't listed gets no note at all. A wrong meaning is worse than none, so nothing is guessed,
and programs are never run to find out.
"""

import functools
import json
import shlex
from dataclasses import dataclass
from pathlib import Path

from athena.core import parts, settings

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "flag_notes.json"
SETTING = "explain_flags"
MAX_PER_LINE = 3
_SEPARATORS = set("|&;()")
_WRAPPERS = {"sudo", "doas", "command", "time", "nice"}


@dataclass(frozen=True)
class Note:
    program: str
    flag: str
    meaning: str

    def __str__(self) -> str:
        return f"{self.flag} {self.meaning}"


@functools.cache
def _table() -> dict:
    table = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    for file in parts.data_files("flag_notes.json"):
        for program, entry in json.loads(file.read_text(encoding="utf-8")).items():
            merged = table.setdefault(program, {"flags": {}})
            merged["flags"] = {**entry.get("flags", {}), **merged["flags"]}
            merged["clusters"] = merged.get("clusters") or entry.get("clusters", False)
    return table


def enabled() -> bool:
    return bool(settings.get(SETTING, True))


def _stages(command: str) -> list[list[str]]:
    """The command's parts, split at pipes and lists. Anything hard to read safely gives none."""
    if "\n" in command or "$(" in command or "`" in command or "<<" in command:
        return []
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        words = list(lexer)
    except ValueError:
        return []
    stages: list[list[str]] = [[]]
    for word in words:
        if word and set(word) <= _SEPARATORS:
            stages.append([])
        else:
            stages[-1].append(word)
    return [stage for stage in stages if stage]


def _lookup(flag: str, flags: dict, clusters: bool) -> list[tuple[str, str]]:
    name = flag.split("=", 1)[0] if flag.startswith("--") else flag
    if name in flags:
        return [(name, flags[name])]
    # -tvf means -t -v -f, but only for programs known to work that way, and only if every letter
    # is known. Elsewhere, like find's -type, one dash doesn't mean separate letters.
    if clusters and not flag.startswith("--") and len(flag) > 2:
        letters = [f"-{letter}" for letter in flag[1:]]
        if all(letter in flags for letter in letters):
            return [(letter, flags[letter]) for letter in letters]
    return []


def notes_for(command: str) -> list[Note]:
    """Every flag in a one-line command with a known meaning, in the order they're used."""
    table = _table()
    notes: list[Note] = []
    for stage in _stages(command):
        while stage and stage[0] in _WRAPPERS:
            stage = stage[1:]
        if not stage:
            continue
        program = Path(stage[0]).name
        entries = [table[program]] if program in table else []
        for word in stage[1:]:
            below = table.get(f"{program} {word}")
            if below:
                entries.append(below)
                break
        if not entries:
            continue
        flags = {name: text for entry in entries for name, text in entry["flags"].items()}
        clusters = any(entry.get("clusters") for entry in entries)
        for word in stage[1:]:
            if word.startswith("-") and word != "-":
                for name, text in _lookup(word, flags, clusters):
                    note = Note(program, name, text)
                    if note not in notes:
                        notes.append(note)
    return notes


def script_notes(script: str) -> list[Note]:
    """Notes for each line of a script. Lines with loops or substitutions are left out."""
    notes: list[Note] = []
    for line in script.splitlines():
        for note in notes_for(line):
            if note not in notes:
                notes.append(note)
    return notes


def short_line(command: str, seen: set[tuple[str, str]] | None = None) -> str:
    """One line for under a command: a few flags, each only once if you pass `seen`."""
    fresh = []
    for note in notes_for(command):
        key = (note.program, note.flag)
        if seen is None or key not in seen:
            fresh.append(note)
    shown = fresh[:MAX_PER_LINE]
    if seen is not None:
        seen.update((note.program, note.flag) for note in shown)
    return "   ".join(str(note) for note in shown)
