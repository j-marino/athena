"""Every command in one small file, so an agent can find one without reading the whole manual.

`data/commands.json` is made by `scripts/catalogue.py`, which takes the names, help and formats from
the CLI itself. What can't be worked out is written there by hand: who may run each, extra words to
find it by, and what an agent would have run without Athena. Stdlib only, for the fast launcher.
"""

import functools
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import NamedTuple

from athena.core import parts

FILE = Path(__file__).resolve().parent.parent / "data" / "commands.json"
# Who may run a command, and how that's said to an agent.
ACCESS = {
    "read": "safe to run",
    "writes": "changes only Athena's own files",
    "network": "contacts other machines",
    "person": "ask the person to run it",
}
MAX_FOUND = 5
_STOP = frozenset(
    "a about all am an and any are as at be been by can did do does for from get give had has have "
    "how i if in into is it its me my of on one or out please run see show so some tell that the "
    "their them there these they this to up us use using want was we what when where which who why "
    "will with would you your command athena".split()
)
_WORD = re.compile(r"[a-z0-9]+")
_ENDINGS = ("ings", "ing", "ies", "ied", "es", "ed", "er", "s", "e", "y")


class Command(NamedTuple):
    name: str
    help: str
    usage: str
    formats: tuple[str, ...]
    access: str
    words: str
    part: str  # The part it needs, if that isn't installed.


@functools.cache
def _raw() -> dict[str, dict]:
    return json.loads(FILE.read_text(encoding="utf-8"))


def commands() -> list[Command]:
    found = []
    for name, entry in _raw().items():
        missing = parts.missing_part_for(name.split()[0]) or ""
        kept = (entry["help"], entry.get("usage", ""), tuple(entry["formats"]), entry["access"])
        found.append(Command(name, *kept, entry.get("words", ""), missing))
    return found


def _stem(word: str) -> str:
    for ending in _ENDINGS:
        if word.endswith(ending) and len(word) - len(ending) >= 3:
            return word[: -len(ending)]
    return word


def _stems(text: str) -> list[str]:
    return [_stem(word) for word in _WORD.findall(text.lower()) if word not in _STOP]


def find(query: str, limit: int = MAX_FOUND) -> list[Command]:
    """The commands that fit these words best. A rare word counts for more than a common one."""
    wanted = set(_stems(query))
    if re.search(r"(^|\s)-{1,2}[a-zA-Z]", query):
        wanted.add(_stem("flag"))  # Something like "tar -xzf".
    rows = [
        (command, set(_stems(command.name)), set(_stems(command.words)), set(_stems(command.help)))
        for command in commands()
    ]
    seen = Counter(stem for _command, *fields in rows for stem in set().union(*fields))
    scored = []
    for command, name, words, text in rows:
        score = sum(
            math.log(1 + len(rows) / seen[stem])
            * (3 * (stem in name) + 3 * (stem in words) + (stem in text))
            for stem in wanted
            if stem in seen
        )
        if score:
            # A safe command first, where two fit as well.
            scored.append((-score, command.access == "person", len(command.name), command))
    return [command for *_order, command in sorted(scored)[:limit]]


def line(command: Command) -> str:
    """One command, ready to run, with who may run it."""
    shown = " ".join(filter(None, ("athena", command.name, command.usage)))
    shown += " --format agent" if "agent" in command.formats else ""
    note = f" Needs the {command.part} part." if command.part else ""
    return f"{shown}  [{command.access}] {command.help}{note}"


def index() -> str:
    """A short help, for when nothing is there to read a long one."""
    groups: dict[str, list[str]] = {}
    for command in commands():
        if not command.part:
            first, _space, rest = command.name.partition(" ")
            groups.setdefault(first, []).append(rest.split(" ")[0])
    lines = ["athena: check this Linux machine, and share tasks and notes. No AI in it.", ""]
    alone = []
    for name, below in groups.items():
        inside = [word for word in dict.fromkeys(below) if word]
        if inside and name in ("agent", "lib", "overview", "system", "recon"):
            lines.append(f"{name}: {' '.join(inside)}")
        else:
            alone.append(name)
    lines += [f"also: {' '.join(alone)}", ""]
    lines += [
        "athena agent find <words>      the command for a job",
        "athena <command> --help        its options",
        "athena <command> --format agent   short output for an AI agent",
        "athena manual                  everything, about 15,000 tokens",
        "",
        "Who may run one: " + "; ".join(f"[{key}] {words}" for key, words in ACCESS.items()),
    ]
    return "\n".join(lines) + "\n"
