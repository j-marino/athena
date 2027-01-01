"""A disposable SQLite FTS5 cache of one library. Deleting it loses nothing.

Each call costs little however big the library grows:
- A kind's folder is only listed again when its time changed, and the listing is trusted only once
  its time is a couple of seconds old, as Git does, so a file made in the same tick isn't missed.
  Every ten minutes everything is listed again anyway, to catch a file edited where it stands.
- Event files only ever grow, so only the lines added since the last call are read.
- What ranking needs from each entry is kept here, so a search reads no entry files. The files
  it returns are still read and hashed by the caller, so trust is always decided on their bytes.
"""

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

from athena.core import settings

from . import format as fmt
from . import store

VERSION = "2"
MAX_CANDIDATES = 200
RACY_NS = 2_000_000_000
FULL_SCAN_NS = 600 * 1_000_000_000
# Field weights: title, tags, paths, avoid, body.
WEIGHTS = {"title": 10, "tags": 5, "paths": 6, "avoid": 3, "body": 1}
_TABLES = ("meta", "meta_dirs", "meta_files", "meta_events", "events", "entry_links", "docs", "fts")
_CREATE = (
    "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE IF NOT EXISTS meta_dirs("
    "relpath TEXT PRIMARY KEY, mtime_ns INTEGER, seen_ns INTEGER)",
    "CREATE TABLE IF NOT EXISTS meta_files("
    "relpath TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER, id TEXT, reason TEXT)",
    "CREATE TABLE IF NOT EXISTS meta_events("
    "relpath TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER, reason TEXT, head TEXT)",
    "CREATE TABLE IF NOT EXISTS events(relpath TEXT, target TEXT, type TEXT, data TEXT)",
    "CREATE INDEX IF NOT EXISTS events_target ON events(target)",
    "CREATE TABLE IF NOT EXISTS entry_links(src TEXT, rel TEXT, dst TEXT, relpath TEXT)",
    "CREATE INDEX IF NOT EXISTS links_src ON entry_links(src)",
    "CREATE TABLE IF NOT EXISTS docs(relpath TEXT PRIMARY KEY, id TEXT, kind TEXT, outcome TEXT,"
    " created_at TEXT, created_by TEXT, tags TEXT, applies_to TEXT, anchors TEXT, terms TEXT,"
    " length INTEGER, simset TEXT)",
    "CREATE INDEX IF NOT EXISTS docs_id ON docs(id)",
    "CREATE INDEX IF NOT EXISTS docs_kind ON docs(kind)",
    "CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5("
    "relpath UNINDEXED, title, tags, paths, avoid, body, tokenize=\"unicode61 tokenchars '_'\")",
)
# Files whose id appears once.
_UNIQUE = (
    "SELECT relpath, id FROM meta_files WHERE reason IS NULL AND id IN "
    "(SELECT id FROM meta_files WHERE reason IS NULL GROUP BY id HAVING count(*) = 1)"
)


def database(library: store.Library) -> Path:
    digest = hashlib.sha256(os.path.realpath(library.root).encode()).hexdigest()[:16]
    return settings.cache_dir() / "library" / f"{digest}.sqlite3"


def fields(entry: fmt.Entry) -> dict[str, list[str]]:
    """An entry's search terms, field by field."""
    return {
        "title": fmt.terms(entry.title),
        "tags": fmt.terms(" ".join(entry.tags)),
        "paths": fmt.terms(" ".join((*entry.applies_to, *entry.anchors))),
        "avoid": fmt.terms(entry.section("Avoid")),
        "body": fmt.terms(entry.body),
    }


def weighted(found: dict[str, list[str]]) -> tuple[dict[str, int], int]:
    counts: dict[str, int] = {}
    length = 0
    for name, words in found.items():
        weight = WEIGHTS[name]
        for word in words:
            counts[word] = counts.get(word, 0) + weight
            length += weight
    return counts, length


class Index:
    def __init__(self, library: store.Library, full: bool = False) -> None:
        self.library = library
        self._full = full
        path = database(library)
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._open_and_sync(str(path))
        except (OSError, sqlite3.DatabaseError):
            try:
                for suffix in ("", "-wal", "-shm"):
                    Path(f"{path}{suffix}").unlink(missing_ok=True)
                self._open_and_sync(str(path))
            except (OSError, sqlite3.DatabaseError):
                # No usable cache folder: build it in memory instead.
                self._open_and_sync(":memory:")

    def _open_and_sync(self, target: str) -> None:
        db = sqlite3.connect(target, isolation_level=None, timeout=10)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("BEGIN IMMEDIATE")
            for statement in _CREATE:
                db.execute(statement)
            found = db.execute("SELECT value FROM meta WHERE key='version'").fetchone()
            if found and found[0] != VERSION:
                for table in _TABLES:
                    db.execute(f"DROP TABLE IF EXISTS {table}")
                for statement in _CREATE:
                    db.execute(statement)
            db.execute("INSERT OR REPLACE INTO meta VALUES('version', ?)", (VERSION,))
            self.db = db
            self._sync_files()
            self._sync_events()
            db.execute("COMMIT")
        except BaseException:
            db.close()
            raise

    # Files.

    def _listing(self) -> tuple[bool, set[str]]:
        """Whether this is a full listing, and the kinds' folders that may have changed."""
        now = time.time_ns()
        last = self.db.execute("SELECT value FROM meta WHERE key='full_scan'").fetchone()
        full = self._full or not last or now - int(last[0]) > FULL_SCAN_NS
        if full:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES('full_scan', ?)", (str(now),))
        known = {row[0]: (row[1], row[2]) for row in self.db.execute("SELECT * FROM meta_dirs")}
        listed = set()
        for kind in fmt.KINDS:
            folder = f"entries/{kind}s"
            try:
                mtime = os.stat(self.library.root / folder, follow_symlinks=False).st_mtime_ns
            except OSError:
                mtime = -1
            was = known.get(folder)
            settled = was and was[0] == mtime and mtime < was[1] - RACY_NS
            if settled and not full:
                continue
            listed.add(folder)
            self.db.execute("INSERT OR REPLACE INTO meta_dirs VALUES(?,?,?)", (folder, mtime, now))
        return full, listed

    def _sync_files(self) -> None:
        """Entry files are never edited in place, so between full listings only names are
        compared: new ones are read, and gone ones forgotten. A full listing also compares each
        file's size and time, for one edited by hand."""
        full, listed = self._listing()
        if not listed:
            return
        known = {
            row[0]: (row[1], row[2])
            for row in self.db.execute("SELECT relpath, size, mtime_ns FROM meta_files")
            if row[0].rsplit("/", 1)[0] in listed
        }
        changed, present = [], set()
        for folder in sorted(listed):
            names = store.entry_names(self.library, folder.rsplit("/", 1)[1][:-1])
            for relpath in sorted(names or ()):
                present.add(relpath)
                if relpath in known and not full:
                    continue
                status = store.stat_entry(self.library, relpath)
                if status is None:
                    present.discard(relpath)
                    continue
                if known.get(relpath) != (status.st_size, status.st_mtime_ns):
                    changed.append((relpath, status.st_size, status.st_mtime_ns))
        gone = [relpath for relpath in known if relpath not in present]
        for relpath in [*gone, *(item[0] for item in changed)]:
            self._forget_file(relpath)
        count = self.db.execute("SELECT count(*) FROM meta_files WHERE reason IS NULL").fetchone()[
            0
        ]
        for relpath, size, mtime in changed:
            entry, reason = None, None
            try:
                if count >= store.MAX_ENTRIES:
                    raise store.Rejected(f"over the limit of {store.MAX_ENTRIES} entries")
                entry = fmt.parse(store.read(self.library, relpath))
                if Path(relpath).parent.name != f"{entry.kind}s":
                    raise store.Rejected("it's in the wrong folder for its kind")
            except (store.Rejected, fmt.BadEntry) as exc:
                entry, reason = None, str(exc)
            self.db.execute(
                "INSERT INTO meta_files VALUES(?,?,?,?,?)",
                (relpath, size, mtime, entry.id if entry else None, reason),
            )
            if entry:
                count += 1
                self._add(relpath, entry)

    def _forget_file(self, relpath: str) -> None:
        for table in ("meta_files", "entry_links", "fts", "docs"):
            self.db.execute(f"DELETE FROM {table} WHERE relpath=?", (relpath,))

    def _add(self, relpath: str, entry: fmt.Entry) -> None:
        found = fields(entry)
        self.db.execute(
            "INSERT INTO fts VALUES(?,?,?,?,?,?)",
            (relpath, *(" ".join(found[name]) for name in WEIGHTS)),
        )
        counts, length = weighted(found)
        simset = sorted(fmt.similarity_tokens(entry.title, entry.tags, entry.body))
        self.db.execute(
            "INSERT INTO docs VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                relpath,
                entry.id,
                entry.kind,
                entry.outcome,
                entry.created_at,
                entry.created_by,
                json.dumps(entry.tags),
                json.dumps(entry.applies_to),
                json.dumps(entry.anchors),
                json.dumps(counts),
                length,
                json.dumps(simset),
            ),
        )
        links = []
        for rel, back, targets in (
            ("supersedes", "superseded_by", entry.supersedes),
            ("related", "related", entry.related),
        ):
            for target in targets:
                links += [(entry.id, rel, target, relpath), (target, back, entry.id, relpath)]
        self.db.executemany("INSERT INTO entry_links VALUES(?,?,?,?)", links)

    # Events.

    def _sync_events(self) -> None:
        known = {
            row[0]: (row[1], row[2], row[3])
            for row in self.db.execute("SELECT relpath, size, mtime_ns, head FROM meta_events")
        }
        present = set()
        for relpath, status in store.event_files(self.library):
            present.add(relpath)
            size, mtime = status.st_size, status.st_mtime_ns
            was = known.get(relpath)
            if was and (was[0], was[1]) == (size, mtime):
                continue
            rows, reason, head, start = [], None, "", 0
            try:
                data = store.read(self.library, relpath, store.MAX_EVENT_BYTES)
                # Only what was added, when what was there before is unchanged.
                if was and was[0] and size > was[0] and was[2]:
                    if hashlib.sha256(data[: was[0]]).hexdigest() == was[2]:
                        start = was[0]
                head = hashlib.sha256(data).hexdigest()
                rows = store.json_lines(data[start:].decode("utf-8", "replace"))
            except store.Rejected as exc:
                reason = str(exc)
            if not start:
                self.db.execute("DELETE FROM events WHERE relpath=?", (relpath,))
            self.db.execute(
                "INSERT OR REPLACE INTO meta_events VALUES(?,?,?,?,?)",
                (relpath, size, mtime, reason, head),
            )
            self.db.executemany(
                "INSERT INTO events VALUES(?,?,?,?)",
                [
                    (relpath, _target(relpath, row), str(row.get("type", "")), json.dumps(row))
                    for row in rows
                ],
            )
        for relpath in set(known) - present:
            self.db.execute("DELETE FROM meta_events WHERE relpath=?", (relpath,))
            self.db.execute("DELETE FROM events WHERE relpath=?", (relpath,))

    def events_for(self, target: str) -> list[tuple[str, dict]]:
        return [
            (relpath, json.loads(data))
            for relpath, data in self.db.execute(
                "SELECT relpath, data FROM events WHERE target=?", (target,)
            )
        ]

    def events(self) -> list[tuple[str, dict]]:
        return [
            (relpath, json.loads(data))
            for relpath, data in self.db.execute("SELECT relpath, data FROM events")
        ]

    def feedback(self, ids: list[str]) -> dict[str, list[dict]]:
        """The confirm and demote events about these entries, for ranking only."""
        found: dict[str, list[dict]] = {}
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            marks = ",".join("?" * len(chunk))
            for target, data in self.db.execute(
                f"SELECT target, data FROM events WHERE target IN ({marks}) "
                "AND type IN ('confirm','demote')",
                chunk,
            ):
                found.setdefault(target, []).append(json.loads(data))
        return found

    # Reading.

    def files(self) -> dict[str, str]:
        """Relative path to entry id, for every usable entry."""
        return dict(self.db.execute(_UNIQUE))

    def relpath_of(self, entry_id: str) -> str | None:
        rows = self.db.execute(
            "SELECT relpath FROM meta_files WHERE reason IS NULL AND id=?", (entry_id,)
        ).fetchall()
        return rows[0][0] if len(rows) == 1 else None

    def of_kind(self, kind: str) -> list[str]:
        usable = self.files()
        rows = self.db.execute("SELECT relpath FROM docs WHERE kind=?", (kind,))
        return [row[0] for row in rows if row[0] in usable]

    def rejected(self) -> list[tuple[str, str]]:
        found = list(
            self.db.execute(
                "SELECT relpath, reason FROM meta_files WHERE reason IS NOT NULL UNION ALL "
                "SELECT relpath, reason FROM meta_events WHERE reason IS NOT NULL"
            )
        )
        duplicates = self.db.execute(
            "SELECT relpath, id FROM meta_files WHERE reason IS NULL AND id IN "
            "(SELECT id FROM meta_files WHERE reason IS NULL GROUP BY id HAVING count(*) > 1)"
        )
        found += [(relpath, f"duplicate id {entry_id}") for relpath, entry_id in duplicates]
        return sorted(found)

    def links(self, entry_id: str) -> list[tuple[str, str]]:
        return sorted(
            set(self.db.execute("SELECT rel, dst FROM entry_links WHERE src=?", (entry_id,)))
        )

    def candidates(self, words: list[str], limit: int = MAX_CANDIDATES) -> list[dict]:
        """Up to `limit` entries holding any of these words, with what ranking needs."""
        if not words:
            return []
        match = " OR ".join(f'"{word}"' for word in words)
        weights = ", ".join(str(value) for value in WEIGHTS.values())
        rows = self.db.execute(
            "SELECT d.relpath, d.id, d.kind, d.outcome, d.created_at, d.created_by, d.tags,"
            " d.applies_to, d.anchors, d.terms, d.length FROM fts JOIN docs d USING(relpath)"
            f" WHERE fts MATCH ? ORDER BY bm25(fts, 0, {weights}) LIMIT ?",
            (match, limit),
        ).fetchall()
        usable = self._usable([row[0] for row in rows])
        keys = ("relpath", "id", "kind", "outcome", "created_at", "created_by")
        found = []
        for row in rows:
            if row[0] not in usable:
                continue
            doc = dict(zip(keys, row[:6], strict=True))
            doc["tags"], doc["applies_to"], doc["anchors"] = (json.loads(v) for v in row[6:9])
            doc["terms"], doc["length"] = json.loads(row[9]), row[10]
            found.append(doc)
        return found

    def similar(self, words: list[str], limit: int = 30) -> list[tuple[str, str, set[str]]]:
        """Entries sharing these words, with their similarity sets, for near-duplicate checks."""
        if not words:
            return []
        match = " OR ".join(f'"{word}"' for word in words)
        rows = self.db.execute(
            "SELECT d.relpath, d.id, d.simset FROM fts JOIN docs d USING(relpath)"
            " WHERE fts MATCH ? ORDER BY bm25(fts, 0, 10, 5, 6, 3, 1) LIMIT ?",
            (match, limit),
        ).fetchall()
        usable = self._usable([row[0] for row in rows])
        return [(r[0], r[1], set(json.loads(r[2]))) for r in rows if r[0] in usable]

    def _usable(self, relpaths: list[str]) -> set[str]:
        if not relpaths:
            return set()
        marks = ",".join("?" * len(relpaths))
        rows = self.db.execute(
            f"SELECT relpath, id FROM meta_files WHERE reason IS NULL AND relpath IN ({marks})",
            relpaths,
        ).fetchall()
        ids = [row[1] for row in rows]
        marks = ",".join("?" * len(ids))
        doubled = {
            row[0]
            for row in self.db.execute(
                f"SELECT id FROM meta_files WHERE reason IS NULL AND id IN ({marks}) "
                "GROUP BY id HAVING count(*) > 1",
                ids,
            )
        }
        return {relpath for relpath, entry_id in rows if entry_id not in doubled}

    def document_frequency(self, word: str) -> int:
        return self.db.execute(
            "SELECT count(*) FROM fts WHERE fts MATCH ?", (f'"{word}"',)
        ).fetchone()[0]

    def size(self) -> int:
        return self.db.execute("SELECT count(*) FROM docs").fetchone()[0]

    def close(self) -> None:
        self.db.close()


def _target(relpath: str, row: dict) -> str:
    if relpath.startswith("events/trust--"):
        return str(row.get("id", ""))
    return str(row.get("target", ""))
