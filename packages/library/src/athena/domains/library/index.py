"""A disposable SQLite FTS5 cache of one library. Deleting it loses nothing."""

import hashlib
import json
import os
import sqlite3
from pathlib import Path

from athena.core import settings

from . import format as fmt
from . import store

VERSION = "1"
MAX_CANDIDATES = 200
_TABLES = ("meta", "meta_files", "meta_events", "events", "entry_links", "fts")
_CREATE = (
    "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE IF NOT EXISTS meta_files("
    "relpath TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER, id TEXT, reason TEXT)",
    "CREATE TABLE IF NOT EXISTS meta_events("
    "relpath TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER, reason TEXT)",
    "CREATE TABLE IF NOT EXISTS events(relpath TEXT, data TEXT)",
    "CREATE TABLE IF NOT EXISTS entry_links(src TEXT, rel TEXT, dst TEXT, relpath TEXT)",
    "CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5("
    "relpath UNINDEXED, title, tags, avoid, body, tokenize=\"unicode61 tokenchars '_'\")",
)
# Files whose id appears once.
_UNIQUE = (
    "SELECT relpath, id FROM meta_files WHERE reason IS NULL AND id IN "
    "(SELECT id FROM meta_files WHERE reason IS NULL GROUP BY id HAVING count(*) = 1)"
)


def database(library: store.Library) -> Path:
    digest = hashlib.sha256(os.path.realpath(library.root).encode()).hexdigest()[:16]
    return settings.cache_dir() / "library" / f"{digest}.sqlite3"


class Index:
    def __init__(self, library: store.Library) -> None:
        self.library = library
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
        db = sqlite3.connect(target, isolation_level=None, timeout=5)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("BEGIN IMMEDIATE")
            for statement in _CREATE:
                db.execute(statement)
            found = db.execute("SELECT value FROM meta WHERE key='version'").fetchone()
            if found and found[0] != VERSION:
                for table in _TABLES:
                    db.execute(f"DROP TABLE {table}")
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

    def _changed(self, table: str, files) -> tuple[list, list]:
        known = {
            row[0]: (row[1], row[2])
            for row in self.db.execute(f"SELECT relpath, size, mtime_ns FROM {table}")
        }
        changed, present = [], set()
        for relpath, status in files:
            present.add(relpath)
            if known.get(relpath) != (status.st_size, status.st_mtime_ns):
                changed.append((relpath, status.st_size, status.st_mtime_ns))
        return changed, [relpath for relpath in known if relpath not in present]

    def _forget_file(self, relpath: str) -> None:
        for table in ("meta_files", "entry_links", "fts"):
            self.db.execute(f"DELETE FROM {table} WHERE relpath=?", (relpath,))

    def _sync_files(self) -> None:
        changed, gone = self._changed("meta_files", store.entry_files(self.library))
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

    def _add(self, relpath: str, entry: fmt.Entry) -> None:
        self.db.execute(
            "INSERT INTO fts VALUES(?,?,?,?,?)",
            (relpath, entry.title, " ".join(entry.tags), entry.section("Avoid"), entry.body),
        )
        links = []
        for rel, back, targets in (
            ("supersedes", "superseded_by", entry.supersedes),
            ("related", "related", entry.related),
        ):
            for target in targets:
                links += [(entry.id, rel, target, relpath), (target, back, entry.id, relpath)]
        self.db.executemany("INSERT INTO entry_links VALUES(?,?,?,?)", links)

    def _sync_events(self) -> None:
        changed, gone = self._changed("meta_events", store.event_files(self.library))
        for relpath in [*gone, *(item[0] for item in changed)]:
            self.db.execute("DELETE FROM meta_events WHERE relpath=?", (relpath,))
            self.db.execute("DELETE FROM events WHERE relpath=?", (relpath,))
        for relpath, size, mtime in changed:
            rows, reason = [], None
            try:
                data = store.read(self.library, relpath, store.MAX_EVENT_BYTES)
                rows = store.json_lines(data.decode("utf-8", "replace"))
            except store.Rejected as exc:
                reason = str(exc)
            self.db.execute(
                "INSERT INTO meta_events VALUES(?,?,?,?)", (relpath, size, mtime, reason)
            )
            self.db.executemany(
                "INSERT INTO events VALUES(?,?)", [(relpath, json.dumps(row)) for row in rows]
            )

    def files(self) -> dict[str, str]:
        """Relative path to entry id, for every usable entry."""
        return dict(self.db.execute(_UNIQUE))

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

    def events(self) -> list[tuple[str, dict]]:
        return [
            (relpath, json.loads(data))
            for relpath, data in self.db.execute("SELECT relpath, data FROM events")
        ]

    def links(self, entry_id: str) -> list[tuple[str, str]]:
        return sorted(
            set(self.db.execute("SELECT rel, dst FROM entry_links WHERE src=?", (entry_id,)))
        )

    def search(self, words: list[str]) -> list[str]:
        """The paths of up to 200 entries holding any of these words."""
        if not words:
            return []
        match = " OR ".join(f'"{word}"' for word in words)
        usable = self.files()
        found = self.db.execute(
            "SELECT relpath FROM fts WHERE fts MATCH ? ORDER BY bm25(fts, 0, 10, 5, 3, 1) LIMIT ?",
            (match, MAX_CANDIDATES),
        )
        return [row[0] for row in found if row[0] in usable]

    def document_frequency(self, word: str) -> int:
        return self.db.execute(
            "SELECT count(*) FROM fts WHERE fts MATCH ?", (f'"{word}"',)
        ).fetchone()[0]

    def size(self) -> int:
        return self.db.execute("SELECT count(*) FROM fts").fetchone()[0]

    def close(self) -> None:
        self.db.close()
