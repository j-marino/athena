"""A log of every recipe Athena ran, kept per section, so you can look back or run one again.

Stored as JSON lines in `~/.local/share/athena/history/<section>.jsonl`. Like progress files, it's
read back as untrusted text.
"""

import json
import os
import threading
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from athena.core.sanitize import sanitize

MAX_OUTPUT_CHARS = 64 * 1024
MAX_ENTRIES = 500
MAX_LOG_BYTES = 8 * 1024 * 1024
_lock = threading.Lock()


@dataclass(frozen=True)
class Entry:
    time: str
    recipe: str
    title: str
    file: str
    commands: tuple[str, ...]
    exit_code: int | None
    timed_out: bool
    output: str

    @property
    def status(self) -> str:
        if self.timed_out:
            return "timed out"
        if self.exit_code is None:
            return "stopped"
        return "ok" if self.exit_code == 0 else f"exit {self.exit_code}"


def log_file(section: str) -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "athena" / "history" / f"{section}.jsonl"


def new_entry(
    recipe: str,
    title: str,
    file: Path,
    commands: tuple[str, ...],
    exit_code: int | None,
    timed_out: bool,
    output: str,
) -> Entry:
    return Entry(
        datetime.now().isoformat(timespec="seconds"),
        recipe,
        title,
        str(file),
        commands,
        exit_code,
        timed_out,
        output[:MAX_OUTPUT_CHARS],
    )


def append(section: str, entry: Entry) -> None:
    """Add an entry. A log that can't be written never stops a scan."""
    file = log_file(section)
    line = json.dumps(asdict(entry), ensure_ascii=False) + "\n"
    with _lock:
        try:
            file.parent.mkdir(parents=True, exist_ok=True)
            with open(file, "a", encoding="utf-8") as log:
                os.fchmod(log.fileno(), 0o600)
                log.write(line)
            if file.stat().st_size > MAX_LOG_BYTES:
                _trim(file)
        except OSError:
            pass


def load(section: str, limit: int = MAX_ENTRIES) -> list[Entry]:
    """Newest first. Damaged lines are skipped."""
    try:
        lines = log_file(section).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    entries = []
    for line in reversed(lines):
        entry = _entry(line)
        if entry is not None:
            entries.append(entry)
            if len(entries) >= limit:
                break
    return entries


def clear(section: str) -> None:
    with _lock:
        log_file(section).unlink(missing_ok=True)


def _trim(file: Path) -> None:
    lines = file.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    file.write_text("".join(lines[-MAX_ENTRIES:]), encoding="utf-8")


def _entry(line: str) -> Entry | None:
    try:
        data = json.loads(line)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None

    def text(key: str) -> str:
        value = data.get(key)
        return sanitize(value) if isinstance(value, str) else ""

    commands = data.get("commands")
    exit_code = data.get("exit_code")
    return Entry(
        text("time"),
        text("recipe"),
        text("title"),
        text("file"),
        tuple(sanitize(c) for c in commands if isinstance(c, str))
        if isinstance(commands, list)
        else (),
        exit_code if isinstance(exit_code, int) and not isinstance(exit_code, bool) else None,
        data.get("timed_out") is True,
        text("output"),
    )
