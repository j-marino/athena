"""Wordlists, kept in one folder per kind, for recipes and tools to use.

They live in `~/.local/share/athena/wordlists/<category>/`. Athena downloads the ones in its
catalogue (`athena/data/wordlists.json`) only when you ask, checks each against its SHA-256, and
records it in a manifest. Any other file you put in those folders is yours: Athena lists and uses
it, but never changes or removes it, and an update to Athena never touches the folder.

Recipes see the folder read-only at /wordlists inside the sandbox, and can use
`{wordlist:passwords}` for the chosen list of a kind.
"""

import gzip
import hashlib
import json
import os
import re
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from athena.core import settings

CATALOGUE_FILE = Path(__file__).resolve().parent.parent.parent / "parts" / "ctf" / "wordlists.json"
CATEGORIES = {
    "passwords": "Passwords, for cracking hashes, archives and steghide",
    "usernames": "Usernames, for logins and account guessing",
    "web-content": "Web paths, for finding hidden directories and files",
    "subdomains": "Subdomains, for DNS discovery",
    "fuzzing": "Fuzzing payloads, for testing how inputs are handled",
    "api": "API endpoints and parameter names",
}
MANIFEST = ".athena-manifest.json"
SANDBOX_DIR = "/wordlists"
MAX_UNPACKED_BYTES = 1024 * 1024 * 1024
CHUNK = 1024 * 1024
_PLACEHOLDER = re.compile(r"\{wordlist:([a-z-]+)\}")


class WordlistError(Exception):
    """A wordlist can't be found, downloaded or removed."""


@dataclass(frozen=True)
class Entry:
    name: str
    category: str
    title: str
    description: str
    url: str
    compression: str
    member: str | None
    bytes: int
    sha256: str
    lines: int
    licence: str
    default: bool

    @property
    def file_name(self) -> str:
        return f"{self.name}.txt"


@dataclass(frozen=True)
class Installed:
    category: str
    path: Path
    entry: Entry | None  # None for a list you added yourself.
    outdated: bool = False  # Athena's catalogue has a newer version.

    @property
    def name(self) -> str:
        return self.entry.name if self.entry else self.path.name


def root() -> Path:
    return settings.data_dir() / "wordlists"


def settings_file() -> Path:
    return settings.config_dir() / "wordlists.json"


def catalogue() -> list[Entry]:
    data = json.loads(CATALOGUE_FILE.read_text(encoding="utf-8"))
    entries = [Entry(**item) for item in data["wordlists"]]
    return [entry for entry in entries if entry.category in CATEGORIES]


def find(name: str) -> Entry:
    for entry in catalogue():
        if entry.name == name:
            return entry
    raise WordlistError(f"There's no wordlist called {name!r}. Run 'athena wordlists list'.")


def installed() -> list[Installed]:
    """Every wordlist in the folders: Athena's downloads and your own files."""
    manifest = _manifest()
    current = {entry.name: entry for entry in catalogue()}
    found = []
    for category in CATEGORIES:
        folder = root() / category
        try:
            files = sorted(path for path in folder.iterdir() if path.is_file())
        except OSError:
            continue
        for path in files:
            if path.name.startswith("."):
                continue
            record = manifest.get(f"{category}/{path.name}")
            entry = current.get(record["name"]) if record else None
            outdated = bool(entry and record and record.get("sha256") != entry.sha256)
            found.append(Installed(category, path, entry, outdated))
    return found


def chosen(category: str) -> Path | None:
    """The list recipes use for a kind: your choice, else Athena's default, else any there."""
    lists = [item for item in installed() if item.category == category]
    preferred = _settings().get("default", {}).get(category)
    for item in lists:
        if preferred and item.path.name in (preferred, f"{preferred}.txt"):
            return item.path
    for item in lists:
        if item.entry and item.entry.default:
            return item.path
    return lists[0].path if lists else None


def set_default(category: str, file_name: str) -> Path:
    if category not in CATEGORIES:
        raise WordlistError(f"Unknown kind {category!r}. Use one of: {', '.join(CATEGORIES)}.")
    matches = [
        item
        for item in installed()
        if item.category == category and item.path.name in (file_name, f"{file_name}.txt")
    ]
    if not matches:
        raise WordlistError(f"There's no {file_name!r} in {root() / category}.")
    settings = _settings()
    settings.setdefault("default", {})[category] = matches[0].path.name
    _write_json(settings_file(), settings)
    return matches[0].path


def human_size(count: float) -> str:
    """Like 52.3 MB."""
    for unit in ("bytes", "KB", "MB"):
        if count < 1024:
            return f"{count:.0f} {unit}" if unit == "bytes" else f"{count:.1f} {unit}"
        count /= 1024
    return f"{count:.1f} GB"


def download(entry: Entry, progress: Callable[[int, int], None] | None = None) -> Path:
    """Download, check and unpack a catalogue wordlist. Your own files are never replaced."""
    import httpx

    folder = root() / entry.category
    target = folder / entry.file_name
    manifest = _manifest()
    key = f"{entry.category}/{entry.file_name}"
    if target.exists() and key not in manifest:
        raise WordlistError(f"{target} is your own file, so Athena won't replace it.")
    if not entry.url.startswith("https://"):
        raise WordlistError("Wordlists are only downloaded over HTTPS.")
    folder.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory(dir=folder, prefix=".download-") as work:
        raw = Path(work) / "download"
        try:
            with (
                httpx.stream(
                    "GET",
                    entry.url,
                    follow_redirects=False,
                    timeout=httpx.Timeout(30, read=120),
                    headers={"User-Agent": "athena-wordlists"},
                ) as response,
                open(raw, "wb") as output,
            ):
                if response.status_code != 200:
                    raise WordlistError(f"The download failed with HTTP {response.status_code}.")
                received = 0
                for chunk in response.iter_bytes(CHUNK):
                    received += len(chunk)
                    if received > entry.bytes:
                        raise WordlistError("The download is bigger than expected, so it stopped.")
                    digest.update(chunk)
                    output.write(chunk)
                    if progress:
                        progress(received, entry.bytes)
        except httpx.HTTPError as exc:
            raise WordlistError(f"The download failed: {exc}") from exc
        if digest.hexdigest() != entry.sha256:
            raise WordlistError("The file doesn't match its expected checksum, so it was not kept.")
        unpacked = Path(work) / "unpacked"
        _unpack(raw, unpacked, entry)
        os.chmod(unpacked, 0o644)
        os.replace(unpacked, target)
    manifest[key] = {"name": entry.name, "sha256": entry.sha256}
    _write_json(root() / MANIFEST, manifest)
    return target


def remove(name: str) -> Path:
    """Remove a list Athena downloaded. Your own files can't be removed this way."""
    manifest = _manifest()
    for key, record in manifest.items():
        if record.get("name") == name:
            path = root() / key
            path.unlink(missing_ok=True)
            del manifest[key]
            _write_json(root() / MANIFEST, manifest)
            return path
    raise WordlistError(
        f"{name!r} isn't a wordlist Athena downloaded. Your own files stay as they are."
    )


def fill(text: str, inside_sandbox: bool) -> tuple[str, list[str]]:
    """Replace {wordlist:kind} with the chosen list's path. Returns the text and missing kinds."""
    missing: list[str] = []

    def path_for(match: re.Match) -> str:
        category = match[1]
        path = chosen(category) if category in CATEGORIES else None
        if path is None:
            missing.append(category)
            return match[0]
        if inside_sandbox:
            return f"{SANDBOX_DIR}/{category}/{path.name}"
        return str(path)

    return _PLACEHOLDER.sub(path_for, text), missing


def _unpack(raw: Path, target: Path, entry: Entry) -> None:
    if entry.compression == "none":
        os.replace(raw, target)
        return
    if entry.compression == "gz":
        with gzip.open(raw, "rb") as source:
            _copy_capped(source, target)
        return
    if entry.compression == "tar.gz":
        # Only the one expected member is read, and its name is never used as a path, so a
        # crafted archive can't write anywhere else.
        with tarfile.open(raw, mode="r:gz") as archive:
            for member in archive:
                if member.name == entry.member and member.isreg():
                    source = archive.extractfile(member)
                    if source is None:
                        break
                    with source:
                        _copy_capped(source, target)
                    return
        raise WordlistError(f"The archive doesn't contain {entry.member}.")
    raise WordlistError(f"Unknown compression {entry.compression!r}.")


def _copy_capped(source, target: Path) -> None:
    written = 0
    with open(target, "wb") as output:
        while chunk := source.read(CHUNK):
            written += len(chunk)
            if written > MAX_UNPACKED_BYTES:
                raise WordlistError("The wordlist unpacks to more than 1 GB, so it was not kept.")
            output.write(chunk)


def _manifest() -> dict[str, dict]:
    return _read_json(root() / MANIFEST)


def _settings() -> dict:
    return _read_json(settings_file())


def _read_json(file: Path) -> dict:
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_json(file: Path, data: dict) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    temp = file.with_name(f".{file.name}.tmp")
    temp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(temp, file)
