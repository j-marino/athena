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
    ) -> None:
        self.start = Path(os.path.realpath(start))
        self.anchor_root = store.find_repo(self.start) or self.start
        self.verifier = verifier
        self.indexes = [Index(library) for library in libraries]
        self.ledger = trust.trusted_here()
        self.local = trust.made_here()
        self.events: dict[str, list[dict]] = {}
        self.signatures: dict[tuple[str, str], list[str]] = {}
        for index in self.indexes:
            for relpath, record in index.events():
                if relpath.startswith("events/trust--"):
                    key = (str(record.get("id")), str(record.get("sha256")))
                    self.signatures.setdefault(key, []).append(record.get("sig"))
                elif record.get("type") in trust.EVENT_TYPES:
                    self.events.setdefault(str(record.get("target")), []).append(record)
        self._items: dict[tuple[Path, str], Item | None] = {}

    def close(self) -> None:
        for index in self.indexes:
            index.close()

    def trusted(self, entry_id: str, sha: str) -> bool:
        if (entry_id, sha) in self.ledger:
            return True
        return any(
            trust.valid_signature(self.verifier, entry_id, sha, signature)
            for signature in self.signatures.get((entry_id, sha), [])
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
        demoted = set()
        for event in self.events.get(entry.id, []):
            authoritative = self._authoritative(event)
            if trusted and not authoritative:
                continue
            if event["type"] == "archive":
                archived = True
            elif event["type"] == "supersede":
                superseded = True
            elif authoritative:
                demoted.add(trust.event_hash(event))
        age = fmt.now() - fmt.parse_time(entry.created_at)
        root = library.repo or self.anchor_root
        stale = any(
            not os.path.isabs(anchor)
            and ".." not in Path(anchor).parts
            and not os.path.exists(root / anchor)
            for anchor in entry.anchors
        )
        return Item(
            entry,
            library,
            relpath,
            sha,
            trusted,
            archived,
            superseded,
            len(demoted),
            not trusted and age > timedelta(days=UNVERIFIED_DAYS),
            stale,
        )

    def items(self) -> list[Item]:
        found = (
            self.load(index, relpath) for index in self.indexes for relpath in sorted(index.files())
        )
        return [item for item in found if item]

    def find(self, entry_id: str) -> Item | None:
        for index in self.indexes:
            for relpath, found in index.files().items():
                if found == entry_id:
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

    def search(self, query: str) -> list[tuple[float, Item]]:
        """Matches for these words, best first."""
        words = list(dict.fromkeys(fmt.tokens(query)))[:64]
        items = [
            item
            for index in self.indexes
            for relpath in index.search(words)
            if (item := self.load(index, relpath))
        ]
        total = sum(index.size() for index in self.indexes)
        containing = {
            word: sum(index.document_frequency(word) for index in self.indexes) for word in words
        }
        scored = rank.scores(
            words,
            [item.entry for item in items],
            total,
            containing,
            host_words(),
            [item.demotes for item in items],
        )
        ranked = [
            (score * (rank.STALE_FACTOR if item.stale else 1.0), item)
            for score, item in zip(scored, items, strict=True)
        ]
        return sorted(ranked, key=lambda pair: (-pair[0], pair[1].entry.id))
