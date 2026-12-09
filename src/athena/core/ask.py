"""Matching a plain-English question to something Athena can answer. There's no AI in this.

It scores your words against a written catalogue of questions, the way a search engine would. So it
understands nothing, and it will miss odd phrasings. When it isn't sure it says so, instead of
guessing, and it always shows which question it's answering. Each part adds its own in a
`questions.json`, and every lesson can be asked about too.
"""

import difflib
import functools
import json
import math
import re
from dataclasses import dataclass, field

from athena.core import learning, parts

K1, B = 1.4, 0.5
# A match needs this share of what you asked, weighted so rare words count most.
CONFIDENT = 0.5
POSSIBLE = 0.3
# Two answers this close are a tie, so it asks instead of picking one.
AMBIGUOUS_GAP = 1.02
MAX_QUESTION = 300
_WORD = re.compile(r"[a-z0-9][a-z0-9+#_.-]*")
_STOP = frozenset(
    """a about am an and any are as at be been being but by can could do does doing did for from get
    got had has have how i if im in into is it its i've just like me might my of on or our please
    right should so some tell than that the their them then there these this those to us was we
    were what when where which will with would you your really actually currently now
    much many very bit all anybody anyone someone somebody else whats show list find give
    make more most so high whether allowed able want need out off up its out""".split()
)
_SYNONYMS = {
    "wifi": "wifi",
    "wi-fi": "wifi",
    "wireless": "wifi",
    "wlan": "wifi",
    "laptop": "machine",
    "computer": "machine",
    "pc": "machine",
    "system": "machine",
    "box": "machine",
    "device": "machine",
    "sluggish": "slow",
    "laggy": "slow",
    "lagging": "slow",
    "lag": "slow",
    "ram": "memory",
    "mem": "memory",
    "safe": "secure",
    "safely": "secure",
    "security": "secure",
    "dangerous": "secure",
    "risky": "secure",
    "login": "log",
    "logins": "log",
    "logon": "log",
    "connect": "log",
    "remote": "ssh",
    "remotely": "ssh",
    "sshd": "ssh",
    "storage": "disk",
    "drive": "disk",
    "hdd": "disk",
    "ssd": "disk",
    "crashed": "failed",
    "crashing": "failed",
    "broken": "failed",
    "fail": "failed",
    "failing": "failed",
    "services": "service",
    "daemon": "service",
    "startup": "boot",
    "starts": "boot",
    "startups": "boot",
    "encrypt": "encrypted",
    "encryption": "encrypted",
    "luks": "encrypted",
    "administrator": "admin",
    "administrators": "admin",
    "superuser": "root",
    "backups": "backup",
    "snapshots": "backup",
    "patch": "update",
    "patched": "update",
    "upgrade": "update",
    "upgrades": "update",
    "firewalld": "firewall",
    "blue": "bluetooth",
    "headphones": "bluetooth",
    "killed": "oom",
    "ports": "port",
    "listening": "port",
    "open": "port",
    "exposed": "port",
    "hack": "attack",
    "hacked": "attack",
    "hacker": "attack",
    "hackers": "attack",
}
_DOES_FLAG = re.compile(
    r"^(?:what(?:'s| is| does)?|explain)\s+(?:the\s+)?(?:flag\s+|option\s+)?"
    r"(.+?)(?:\s+(?:do|does|mean|means|flag|option))?\??$",
    re.IGNORECASE,
)


def _stem(word: str) -> str:
    for ending in ("ing", "ed", "es", "s"):
        if word.endswith(ending) and len(word) - len(ending) >= 3 and not word.endswith("ss"):
            return word[: -len(ending)]
    return word


def tokens(text: str) -> list[str]:
    """The words that carry meaning, in a common form."""
    found = []
    for word in _WORD.findall(text.casefold()):
        word = word.strip(".-")
        if len(word) > 1 and word not in _STOP:
            found.append(_stem(_SYNONYMS.get(word, word)))
    return found


@dataclass(frozen=True)
class Entry:
    id: str
    question: str  # What's shown, so you can tell at once if it matched the wrong thing.
    phrasings: tuple[tuple[str, ...], ...]
    sections: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    lesson: str = ""
    says: str = ""
    part: str = ""


@dataclass(frozen=True)
class Match:
    entry: Entry
    score: float


@dataclass
class Answer:
    kind: str  # one of answered, unsure, unknown, not_installed, flags
    question: str
    best: Match | None = None
    others: list[Match] = field(default_factory=list)
    part: str = ""
    notes: list = field(default_factory=list)


@functools.cache
def catalogue() -> tuple[Entry, ...]:
    """Every question the installed parts know, plus each lesson."""
    entries: dict[str, Entry] = {}
    for file in parts.data_files("questions.json"):
        data = json.loads(file.read_text(encoding="utf-8"))
        for item in data.get("questions", []):
            phrasings = tuple(
                tuple(tokens(text)) for text in [item["question"], *item.get("ask", [])]
            )
            entries[item["id"]] = Entry(
                item["id"],
                item["question"],
                phrasings,
                tuple(item.get("sections", ())),
                tuple(item.get("rules", ())),
                item.get("lesson", ""),
                item.get("says", ""),
                file.parent.name,
            )
    for topic, (title, _text) in learning.lessons().items():
        name = f"lesson:{topic}"
        words = (tuple(tokens(title)), tuple(tokens(topic.replace("-", " "))))
        if name not in entries:
            entries[name] = Entry(name, title, words, lesson=topic)
    return tuple(sorted(entries.values(), key=lambda entry: entry.id))


@functools.cache
def _index() -> tuple[dict[str, float], float]:
    phrasings = [phrasing for entry in catalogue() for phrasing in entry.phrasings]
    total = max(1, len(phrasings))
    counts: dict[str, int] = {}
    for phrasing in phrasings:
        for word in set(phrasing):
            counts[word] = counts.get(word, 0) + 1
    idf = {word: math.log(1 + (total - n + 0.5) / (n + 0.5)) for word, n in counts.items()}
    average = sum(len(phrasing) for phrasing in phrasings) / total
    return idf, average


def _corrected(word: str, known: dict[str, float]) -> str:
    """Forgive a typo in a longer word. Short ones would match too much."""
    if word in known or len(word) < 5:
        return word
    close = difflib.get_close_matches(word, known, n=1, cutoff=0.84)
    return close[0] if close else word


def _score(words: list[str], phrasing: tuple[str, ...], idf: dict, average: float) -> float:
    """How much of what was asked this phrasing covers, from 0 to 1, by BM25-weighted words."""
    if not words or not phrasing:
        return 0.0
    rare_default = max(idf.values(), default=1.0)
    possible = sum(idf.get(word, rare_default) for word in words)
    length = len(phrasing)
    got = 0.0
    for word in words:
        count = phrasing.count(word)
        if count:
            saturation = count * (K1 + 1) / (count + K1 * (1 - B + B * length / max(average, 1)))
            got += idf.get(word, 0.0) * min(saturation, 1.0)
    covered = got / possible if possible else 0.0
    # Matching a whole short phrasing is stronger than a word or two of a long one.
    own = len(set(words) & set(phrasing)) / len(set(phrasing))
    return covered * 0.8 + own * 0.2


def search(question: str) -> list[Match]:
    idf, average = _index()
    words = [_corrected(word, idf) for word in tokens(question)]
    matches = []
    for entry in catalogue():
        best = max(
            (_score(words, phrasing, idf, average) for phrasing in entry.phrasings), default=0
        )
        if best > 0:
            matches.append(Match(entry, round(best, 4)))
    return sorted(matches, key=lambda match: (-match.score, match.entry.id))


def _part_for_topic(question: str) -> str:
    """A part that isn't installed but covers this. Whole phrases only, and it doesn't answer."""
    text = " ".join(_WORD.findall(question.casefold()))
    here = {part.name for part in parts.installed().parts}
    for name, entry in parts.catalogue().items():
        if name not in here:
            for topic in entry.get("topics", []):
                if re.search(rf"\b{re.escape(topic)}\b", text):
                    return name
    return ""


def _flag_question(question: str) -> list:
    """`what does tar -x do` asks about flags. Those answers come from the flag notes."""
    from athena.core import flag_notes

    match = _DOES_FLAG.match(question.strip())
    if not match or " -" not in f" {match[1]}":
        return []
    notes = flag_notes.notes_for(match[1])
    if notes:
        return notes
    # Not in Athena's notes, so try the program's manual, if a part can read those.
    provider = parts.provider("command_help")
    return provider.notes_for(match[1]) if provider else []


def answer(question: str) -> Answer:
    question = question.strip()[:MAX_QUESTION]
    notes = _flag_question(question)
    if notes:
        return Answer("flags", question, notes=notes)
    found = search(question)
    best = found[0] if found else None
    if best and best.score >= CONFIDENT:
        close = [m for m in found[1:4] if best.score < m.score * AMBIGUOUS_GAP]
        if not close:
            return Answer("answered", question, best, found[1:3])
        return Answer("unsure", question, best, close[:2])
    missing = _part_for_topic(question)
    if missing:
        return Answer("not_installed", question, part=missing)
    if best and best.score >= POSSIBLE:
        return Answer("unsure", question, best, found[1:3])
    return Answer("unknown", question)
