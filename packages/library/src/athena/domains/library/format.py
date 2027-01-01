"""What an entry file looks like: `---json` frontmatter, then Markdown."""

import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime

SCHEMA = "athena.entry/1"
KINDS = ("attempt", "finding", "decision", "playbook", "inbox", "handoff")
PREFIXES = {kind: kind[0].upper() for kind in KINDS}
OUTCOMES = ("", "dead_end", "worked")
ID_PATTERN = re.compile(r"[AFDPIH]-[0-9a-f]{12}")
_TOKEN = re.compile(r"[A-Za-z0-9_]{2,64}")
_FENCE = re.compile(r"(?ms)^```.*?(?:^```|\Z)")


class BadEntry(ValueError):
    """A file that isn't a usable entry. The message says why."""


@dataclass(frozen=True)
class Entry:
    id: str
    kind: str
    scope: str
    title: str
    tags: tuple[str, ...]
    applies_to: tuple[str, ...]
    anchors: tuple[str, ...]
    supersedes: tuple[str, ...]
    related: tuple[str, ...]
    outcome: str
    probe_argv: tuple[str, ...]
    created_at: str
    created_by: str
    body: str

    def section(self, name: str) -> str:
        match = re.search(
            rf"(?ims)^##[ \t]+{re.escape(name)}[ \t]*$\n?(.*?)(?=^##[ \t]|\Z)", self.body
        )
        return match.group(1).strip() if match else ""

    def commands(self) -> list[str]:
        found = []
        for line in self.section("Commands").splitlines():
            line = line.strip().removeprefix("- ").strip("`").removeprefix("$ ").strip()
            if line and not line.startswith("`") and line not in ("sh", "bash", "shell"):
                found.append(line)
        return found

    def prose(self, name: str) -> str:
        """A section with its code blocks left out."""
        return _FENCE.sub("", self.section(name)).strip()


def now() -> datetime:
    return datetime.now(UTC)


def timestamp() -> str:
    return now().strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text: str) -> datetime:
    when = datetime.fromisoformat(text)
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def new_id(kind: str) -> str:
    return f"{PREFIXES[kind]}-{secrets.token_hex(6)}"


def lf_sha256(raw: bytes) -> str:
    """The same on Windows and Linux checkouts of one file."""
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def tokens(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_ENDINGS = ("ings", "ing", "ies", "ied", "es", "ed", "s")
_KEEP = frozenset("is was has this its yes class process access address pass less unless".split())


def stem(word: str) -> str:
    """A light, fixed stem, so "tests", "testing" and "tested" meet. Numbers stay as they are."""
    if len(word) <= 4 or word.isdigit() or word in _KEEP or "_" in word:
        return word
    for ending in _ENDINGS:
        if word.endswith(ending) and len(word) - len(ending) >= 3:
            base = word[: -len(ending)]
            return base + "y" if ending in ("ies", "ied") else base
    return word


def terms(text: str) -> list[str]:
    """Search terms: every word, and the parts of code names and paths, stemmed.

    `render_total` gives render_total, render and total. `fmt_0137.py` gives fmt_0137, fmt, 0137
    and py. `parseDate` gives parsedate, parse and date. The same function reads notes and
    questions, so they meet on the same terms.
    """
    found: list[str] = []
    for raw in _TOKEN.findall(text):
        word = raw.lower()
        found.append(stem(word))
        pieces = [p for chunk in raw.split("_") for p in _CAMEL.split(chunk) if p]
        if len(pieces) > 1:
            found += [stem(p.lower()) for p in pieces if len(p) >= 2]
    return found


def _unique(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise BadEntry("a frontmatter key is repeated")
    return found


def _refuse_constant(value):
    raise BadEntry(f"{value} isn't JSON")


def _strings(data: dict, key: str, limit: int = 64) -> tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or len(value) > limit:
        raise BadEntry(f"{key} must be a short list")
    if not all(isinstance(item, str) and len(item) <= 500 for item in value):
        raise BadEntry(f"{key} must hold short text")
    return tuple(value)


def _string(data: dict, key: str, limit: int = 200) -> str:
    value = data.get(key, "")
    if not isinstance(value, str) or len(value) > limit:
        raise BadEntry(f"{key} must be short text")
    return value


def parse(raw: bytes) -> Entry:
    try:
        text = raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError as exc:
        raise BadEntry("not UTF-8") from exc
    if not text.startswith("---json\n"):
        raise BadEntry("no ---json frontmatter")
    head, fence, body = text[len("---json\n") :].partition("\n---\n")
    if not fence:
        raise BadEntry("the frontmatter never ends")
    try:
        data = json.loads(head, object_pairs_hook=_unique, parse_constant=_refuse_constant)
    except BadEntry:
        raise
    except (ValueError, RecursionError) as exc:
        raise BadEntry("the frontmatter isn't valid JSON") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise BadEntry(f"not an {SCHEMA} entry")
    kind, entry_id = _string(data, "kind"), _string(data, "id")
    if kind not in KINDS:
        raise BadEntry("unknown kind")
    if not ID_PATTERN.fullmatch(entry_id) or entry_id[0] != PREFIXES[kind]:
        raise BadEntry("the id doesn't fit its kind")
    links = data.get("links", {})
    if not isinstance(links, dict):
        raise BadEntry("links must be a table")
    title = _string(data, "title")
    if not title.strip():
        raise BadEntry("no title")
    outcome = _string(data, "outcome")
    if outcome not in OUTCOMES:
        raise BadEntry("unknown outcome")
    created_at = _string(data, "created_at")
    try:
        parse_time(created_at)
    except ValueError as exc:
        raise BadEntry("created_at isn't a date") from exc
    # Any other key, such as a "status" claiming to be verified, is never read.
    return Entry(
        entry_id,
        kind,
        _string(data, "scope"),
        title,
        _strings(data, "tags"),
        _strings(data, "applies_to"),
        _strings(data, "anchors"),
        _strings(links, "supersedes"),
        _strings(links, "related"),
        outcome,
        _strings(data, "probe_argv"),
        created_at,
        _string(data, "created_by"),
        body,
    )


def render(entry: Entry) -> bytes:
    data = {
        "schema": SCHEMA,
        "id": entry.id,
        "kind": entry.kind,
        "scope": entry.scope,
        "title": entry.title,
        "tags": list(entry.tags),
        "applies_to": list(entry.applies_to),
        "anchors": list(entry.anchors),
        "links": {"supersedes": list(entry.supersedes), "related": list(entry.related)},
        "outcome": entry.outcome,
        "probe_argv": list(entry.probe_argv),
        "created_at": entry.created_at,
        "created_by": entry.created_by,
    }
    head = json.dumps(data, ensure_ascii=False, indent=1)
    return f"---json\n{head}\n---\n{entry.body}".encode()


def similarity_tokens(title: str, tags, body: str) -> set[str]:
    kept = "\n".join(line for line in body.splitlines() if not line.startswith("##"))
    return set(tokens(f"{title} {' '.join(tags)} {kept}"))


def jaccard(one: set[str], other: set[str]) -> float:
    return len(one & other) / len(one | other) if one | other else 0.0
