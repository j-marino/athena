"""The libraries you can see from a folder, and where each entry in them stands now."""

import os
import platform
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from . import format as fmt
from . import rank, store, trust
from .index import Index

UNVERIFIED_DAYS = 21
REVIEW_DEMOTES = 2
CORROBORATE = 2
AGENT_EVENTS = ("confirm",)


@dataclass(frozen=True)
class Item:
    entry: fmt.Entry
    library: store.Library
    relpath: str
    sha: str
    trusted: bool
    archived: bool
    superseded: bool
    demotes: int  # Only those made here or signed.
    expired: bool
    stale: bool
    confirmers: tuple[str, ...] = ()  # Agents other than its author, made here or signed.
    changed_since: bool = False  # A file it names changed after it was written.

    @property
    def corroborated(self) -> bool:
        """Two agents besides its author said it held. Agents' word, not a person's."""
        return len(self.confirmers) >= CORROBORATE

    @property
    def standing(self) -> str:
        if self.trusted:
            return "trusted"
        return "corroborated" if self.corroborated else "unverified"

    @property
    def active(self) -> bool:
        return not (self.archived or self.superseded)

    @property
    def needs_review(self) -> bool:
        return self.demotes >= REVIEW_DEMOTES

    @property
    def for_preflight(self) -> bool:
        return (
            self.active
            and not self.expired
            and not self.needs_review
            and self.entry.kind not in ("inbox", "handoff")
        )

    @property
    def flags(self) -> list[str]:
        names = ("archived", "superseded", "expired", "stale", "needs_review")
        return [name for name in names if getattr(self, name)]


def host_words() -> set[str]:
    """What an entry's applies_to can name to mean this machine."""
    found = {platform.machine().lower(), platform.node().lower(), platform.system().lower()}
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        key, _separator, value = line.partition("=")
        if key in ("ID", "ID_LIKE"):
            found.update(value.strip().strip("\"'").lower().split())
    return found - {""}


def visible(start: Path) -> tuple[list[store.Library], Path | None]:
    """The libraries to read, and the project whose library is hidden until it's trusted."""
    found, hidden = [], None
    own = store.personal()
    if own.root.is_dir():
        found.append(own)
    repo = store.find_repo(start)
    if repo:
        inside = store.in_repo(repo)
        if inside.root.is_dir():
            if trust.repo_trusted(repo):
                found.append(inside)
            else:
                hidden = repo
        outside = store.external(repo, trust.root_commit(repo))
        if outside.root.is_dir():
            found.append(outside)
    return found, hidden


class View:
    def __init__(
        self,
        libraries: list[store.Library],
        start: Path,
        verifier: trust.Verifier | None = None,
        full: bool = False,
    ) -> None:
        self.start = Path(os.path.realpath(start))
        self.anchor_root = store.find_repo(self.start) or self.start
        self.verifier = verifier
        self.indexes = [Index(library, full=full) for library in libraries]
        self._ledger: set[tuple[str, str]] | None = None
        self._local: set[str] | None = None
        self._items: dict[tuple[Path, str], Item | None] = {}

    @property
    def ledger(self) -> set[tuple[str, str]]:
        if self._ledger is None:
            self._ledger = trust.trusted_here()
        return self._ledger

    @property
    def local(self) -> set[str]:
        if self._local is None:
            self._local = trust.made_here()
        return self._local

    def _events(self, index: Index, entry_id: str) -> list[dict]:
        return [
            record
            for relpath, record in index.events_for(entry_id)
            if not relpath.startswith("events/trust--")
            and record.get("type") in (*trust.EVENT_TYPES, *AGENT_EVENTS)
        ]

    def _signatures(self, entry_id: str, sha: str) -> list:
        return [
            record.get("sig")
            for index in self.indexes
            for relpath, record in index.events_for(entry_id)
            if relpath.startswith("events/trust--") and str(record.get("sha256")) == sha
        ]

    @property
    def signatures(self) -> dict[tuple[str, str], list]:
        """Every trust signature, by entry and hash. Reads them all, so only gc uses it."""
        found: dict[tuple[str, str], list] = {}
        for index in self.indexes:
            for relpath, record in index.events():
                if relpath.startswith("events/trust--"):
                    key = (str(record.get("id")), str(record.get("sha256")))
                    found.setdefault(key, []).append(record.get("sig"))
        return found

    def close(self) -> None:
        for index in self.indexes:
            index.close()

    def trusted(self, entry_id: str, sha: str) -> bool:
        if (entry_id, sha) in self.ledger:
            return True
        return any(
            trust.valid_signature(self.verifier, entry_id, sha, signature)
            for signature in self._signatures(entry_id, sha)
        )

    def _authoritative(self, event: dict) -> bool:
        if trust.event_hash(event) in self.local:
            return True
        return trust.valid_signature(self.verifier, *trust.signed_as(event), event.get("sig"))

    def load(self, index: Index, relpath: str) -> Item | None:
        """The entry as it is on disk now: what's trusted is decided on these exact bytes."""
        key = (index.library.root, relpath)
        if key not in self._items:
            self._items[key] = self._load(index, relpath)
        return self._items[key]

    def _load(self, index: Index, relpath: str) -> Item | None:
        library = index.library
        try:
            raw = store.read(library, relpath)
            entry = fmt.parse(raw)
        except (store.Rejected, fmt.BadEntry):
            return None
        sha = fmt.lf_sha256(raw)
        trusted = self.trusted(entry.id, sha)
        archived = superseded = False
        demoted, confirmers = set(), set()
        for event in self._events(index, entry.id):
            authoritative = self._authoritative(event)
            kind = event["type"]
            if kind in AGENT_EVENTS:
                # Agents' word counts only when it was given here or signed.
                if not authoritative:
                    continue
                confirmers.add(" ".join(str(event.get("by", "")).split())[:40])
                continue
            if trusted and not authoritative:
                continue
            if kind == "archive":
                archived = True
            elif kind == "supersede":
                superseded = True
            elif authoritative:
                demoted.add(trust.event_hash(event))
        confirmers -= {"", entry.created_by}
        age = fmt.now() - fmt.parse_time(entry.created_at)
        root = library.repo or self.anchor_root
        stale = any(
            not os.path.isabs(anchor)
            and ".." not in Path(anchor).parts
            and not os.path.exists(root / anchor)
            for anchor in entry.anchors
        )
        corroborated = len(confirmers) >= CORROBORATE
        return Item(
            entry,
            library,
            relpath,
            sha,
            trusted,
            archived,
            superseded,
            len(demoted),
            not trusted and not corroborated and age > timedelta(days=UNVERIFIED_DAYS),
            stale,
            tuple(sorted(confirmers)),
            _changed_since(root, entry),
        )

    def items(self, kind: str | None = None) -> list[Item]:
        found = (
            self.load(index, relpath)
            for index in self.indexes
            for relpath in sorted(index.of_kind(kind) if kind else index.files())
        )
        return [item for item in found if item]

    def find(self, entry_id: str) -> Item | None:
        for index in self.indexes:
            relpath = index.relpath_of(entry_id)
            if relpath:
                return self.load(index, relpath)
        return None

    def links(self, entry_id: str) -> list[tuple[str, str]]:
        return sorted({link for index in self.indexes for link in index.links(entry_id)})

    def rejected(self) -> list[dict]:
        return [
            {"scope": index.library.scope, "file": relpath, "reason": reason}
            for index in self.indexes
            for relpath, reason in index.rejected()
        ]

    def search(self, query: str, want: int = 40) -> list[tuple[float, Item]]:
        """Matches for these words, best first. Ranked from the index, then the best are read
        from disk, so what's shown and whether it's trusted come from the files as they are."""
        ranked = self.rank(query)[:want]
        found = []
        for score, _matched, index, relpath in ranked:
            item = self.load(index, relpath)
            if item:
                factor = rank.STALE_FACTOR if item.stale else 1.0
                factor *= CHANGED_FACTOR if item.changed_since else 1.0
                found.append((score * factor / (1.0 + item.demotes), item))
        return sorted(found, key=lambda pair: (-pair[0], pair[1].entry.id))

    def rank(self, query: str) -> list[tuple]:
        """(score, own terms matched, index, relpath), best first, without reading entry files."""
        words = list(dict.fromkeys(fmt.terms(query)))[:64]
        widened = rank.widen(words)
        total = sum(index.size() for index in self.indexes)
        containing = {
            word: sum(index.document_frequency(word) for index in self.indexes) for word in widened
        }
        repo = store.find_repo(self.start)
        repo_name = store.repo_label(repo) if repo else ""
        host = host_words()
        ledger_ids = {entry_id for entry_id, _sha in self.ledger}
        found = []
        for index in self.indexes:
            docs = index.candidates(list(widened))
            said_raw = index.feedback([doc["id"] for doc in docs])
            said = {
                doc["id"]: rank.agreement(said_raw.get(doc["id"], []), doc["created_by"])
                for doc in docs
            }
            trusted = {doc["id"] for doc in docs} & ledger_ids
            scores = rank.score_docs(
                widened,
                docs,
                total,
                containing,
                host,
                said,
                trusted,
                repo_name,
            )
            found += [
                (score, matched, index, doc["relpath"])
                for (score, matched), doc in zip(scores, docs, strict=True)
            ]
        return sorted(found, key=lambda row: (-row[0], row[3]))

    def near_duplicate(self, entry: fmt.Entry, library: store.Library, limit: float) -> Item | None:
        """An active entry in this library that says nearly the same, if there is one."""
        words = fmt.similarity_tokens(entry.title, entry.tags, entry.body)
        query = list(dict.fromkeys(fmt.terms(f"{entry.title} {' '.join(entry.tags)}")))[:32]
        for index in self.indexes:
            if index.library.root != library.root:
                continue
            for relpath, _entry_id, others in index.similar(query):
                if fmt.jaccard(words, others) >= limit:
                    item = self.load(index, relpath)
                    if item and item.active:
                        return item
        return None


CHANGED_FACTOR = 0.85


def _changed_since(root: Path, entry: fmt.Entry) -> bool:
    """A file the entry names was changed after the entry was written. A hint, not proof."""
    try:
        written = fmt.parse_time(entry.created_at).timestamp()
    except ValueError:
        return False
    for name in (*entry.anchors, *entry.applies_to):
        if os.path.isabs(name) or ".." in Path(name).parts or "/" not in name and "." not in name:
            continue
        try:
            if os.stat(root / name).st_mtime > written + 60:
                return True
        except (OSError, ValueError):
            continue
    return False
