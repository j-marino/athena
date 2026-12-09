"""Seeing the commands you run in your own terminals, for the assistant's suggestions.

A small hook in your shell's startup file sends each command after it finishes, with its exit
code and folder. It never sends what you type before pressing Enter, or any output.

- It only sends anything while an Athena assistant is running (a marker file exists).
- Commands go to a file in $XDG_RUNTIME_DIR, which only you can read and which is kept in memory
  and cleared when you log out. Athena deletes them once no assistant is watching. Without
  $XDG_RUNTIME_DIR the hook does nothing, rather than use a shared folder like /tmp.
- Commands starting with a space are never sent, the same as for shell history.
- If you turn on tips, the hook also writes commands to a separate private file there. When the
  terminal closes it adds its aliases and function names, so a tip is never about a name that
  means something else in your shell. Athena reduces it all to shapes and deletes the files. See
  domains/shell/tips.py.
- Passwords, tokens and keys in commands are hidden before Athena looks at them.

Install it with `athena assist install`, and remove it with `athena assist uninstall`.
"""

import os
import re
import secrets
import stat
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from athena.core import settings
from athena.core.sanitize import sanitize

SHELLS = ("zsh", "bash", "fish")
FIELD, RECORD = "\x1f", "\x1e"
MAX_COMMAND = 4000
MAX_READ = 256 * 1024
RC_FILES = {
    "zsh": Path("~/.zshrc"),
    "bash": Path("~/.bashrc"),
    "fish": Path("~/.config/fish/conf.d/athena.fish"),
}
RC_MARKER = "# Athena terminal assistant"

HOOKS_DIR = Path(__file__).resolve().parent.parent / "data" / "shell"

_SECRETS = (
    # --password=x, --token x, -p x for tools where -p is a password
    (
        re.compile(r"(?i)(--?(?:pass(?:word|wd|phrase)?|token|secret|api[-_]?key|auth)[= ])(\S+)"),
        r"\1••••",
    ),
    (
        re.compile(r"(?i)\b(\w*(?:pass(?:word)?|token|secret|api_?key|private_?key)\w*=)(\S+)"),
        r"\1••••",
    ),
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+@"), r"\1••••@"),
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic|token)\s+)\S+"), r"\1••••"),
    (re.compile(r"(?i)\b(sshpass\s+-p\s*)(\S+)"), r"\1••••"),
    (re.compile(r"(?i)\b(mysql\b[^|;&]*?\s-p)(\S+)"), r"\1••••"),
)


class TerminalError(Exception):
    """The terminal can't be watched."""


@dataclass(frozen=True)
class Command:
    shell: str  # The shell's process ID, to tell terminals apart.
    exit_code: int
    folder: str
    text: str

    @property
    def failed(self) -> bool:
        return self.exit_code != 0


def runtime_dir() -> Path:
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base:
        raise TerminalError(
            "$XDG_RUNTIME_DIR isn't set, so there's no private place to pass commands through."
        )
    return Path(base) / "athena-assist"


def hook(shell: str) -> str:
    """The hook's code for a shell. It's in athena/data/shell/, to read before installing."""
    if shell not in SHELLS:
        raise TerminalError(f"Athena supports {', '.join(SHELLS)}, not {shell!r}.")
    return (HOOKS_DIR / f"athena.{shell}").read_text(encoding="utf-8")


def hook_file(shell: str) -> Path:
    return settings.config_dir() / "shell" / f"athena.{shell}"


def installed_shells() -> list[str]:
    found = []
    for shell, rc in RC_FILES.items():
        try:
            if RC_MARKER in rc.expanduser().read_text(encoding="utf-8", errors="replace"):
                found.append(shell)
        except OSError:
            continue
    return found


def install(shell: str) -> Path:
    """Write the hook and load it from the shell's startup file. Running it twice is harmless."""
    text = hook(shell)
    file = hook_file(shell)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")
    rc = RC_FILES[shell].expanduser()
    if shell == "fish":
        # conf.d files load by themselves, so the hook goes straight there.
        rc.parent.mkdir(parents=True, exist_ok=True)
        rc.write_text(f"{RC_MARKER}\n{text}", encoding="utf-8")
        return rc
    current = rc.read_text(encoding="utf-8") if rc.exists() else ""
    if RC_MARKER not in current:
        line = f'\n{RC_MARKER}\n[ -f "{file}" ] && source "{file}"\n'
        with open(rc, "a", encoding="utf-8") as output:
            output.write(line)
    return rc


def uninstall(shell: str) -> Path:
    rc = RC_FILES[shell].expanduser()
    hook_file(shell).unlink(missing_ok=True)
    if shell == "fish":
        rc.unlink(missing_ok=True)
        return rc
    try:
        lines = rc.read_text(encoding="utf-8").splitlines(keepends=True)
    except OSError:
        return rc
    kept, skip = [], False
    for line in lines:
        if line.strip() == RC_MARKER:
            skip = True
            continue
        if skip and "athena." in line and "source" in line:
            skip = False
            continue
        skip = False
        kept.append(line)
    rc.write_text("".join(kept).rstrip("\n") + "\n", encoding="utf-8")
    return rc


def redact(text: str) -> str:
    for pattern, replacement in _SECRETS:
        text = pattern.sub(replacement, text)
    return text


class Watcher:
    """Reads the commands your shells send while it runs. Use it as a context manager.

    Several can run at once, like the TUI and `athena assist`. The commands file is removed when
    the last one stops.
    """

    def __init__(self) -> None:
        self._dir = runtime_dir()
        # The process ID first, to check it's still running. The rest makes each watcher unique.
        self._reader = self._dir / "readers" / f"{os.getpid()}.{secrets.token_hex(4)}"
        self._offset = 0

    def __enter__(self) -> "Watcher":
        self._prepare()
        (self._dir / "readers").mkdir(mode=0o700, exist_ok=True)
        self._reader.touch(mode=0o600)
        (self._dir / "on").touch(mode=0o600)
        commands = self._dir / "commands"
        self._offset = commands.stat().st_size if commands.exists() else 0
        return self

    def __exit__(self, *_exc) -> None:
        self._reader.unlink(missing_ok=True)
        if not self._live_readers():
            (self._dir / "on").unlink(missing_ok=True)
            (self._dir / "commands").unlink(missing_ok=True)

    def read(self) -> list[Command]:
        """Commands run since the last read. Never blocks."""
        file = self._dir / "commands"
        try:
            size = file.stat().st_size
            if size < self._offset:  # Another reader cleared it.
                self._offset = 0
            if size == self._offset:
                return []
            with open(file, "rb") as source:
                source.seek(self._offset)
                data = source.read(MAX_READ)
        except OSError:
            return []
        end = data.rfind(RECORD.encode())
        if end == -1:
            return []  # A command is still being written.
        self._offset += end + 1
        commands = []
        for record in data[: end + 1].decode("utf-8", "replace").split(RECORD):
            command = _parse(record)
            if command is not None:
                commands.append(command)
        self._tidy(file)
        return commands

    def follow(self, interval: float = 0.3) -> Iterator[Command]:
        while True:
            yield from self.read()
            time.sleep(interval)

    def _prepare(self) -> None:
        self._dir.mkdir(mode=0o700, exist_ok=True)
        info = os.lstat(self._dir)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise TerminalError(
                f"{self._dir} isn't a private folder of yours, so Athena won't use it."
            )

    def _live_readers(self) -> list[Path]:
        live = []
        for reader in (self._dir / "readers").glob("*"):
            try:
                os.kill(int(reader.name.split(".")[0]), 0)
            except (ValueError, ProcessLookupError):
                reader.unlink(missing_ok=True)
                continue
            except PermissionError:
                pass
            live.append(reader)
        return live

    def _tidy(self, file: Path) -> None:
        # Keep the file small: when this is the only reader and it has read everything, empty it.
        if self._offset > 64 * 1024 and len(self._live_readers()) <= 1:
            try:
                if file.stat().st_size == self._offset:
                    file.write_bytes(b"")
                    self._offset = 0
            except OSError:
                pass


def _parse(record: str) -> Command | None:
    parts = record.split(FIELD, 3)
    if len(parts) != 4 or not parts[3].strip():
        return None
    shell, code, folder, text = parts
    try:
        exit_code = int(code)
    except ValueError:
        exit_code = 0
    text = redact(sanitize(text.strip()))[:MAX_COMMAND]
    return Command(sanitize(shell), exit_code, sanitize(folder), text)
