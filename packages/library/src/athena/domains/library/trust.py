"""Who trusts what. A file can never vouch for itself.

An entry is trusted when this machine's ledger holds its exact contents, or when someone in your
allowed_signers signed them. An event may hide or lower a trusted entry only if it was made here
or is signed. A project library that came with a clone stays hidden until the repository is trusted.
"""

import hashlib
import json
import os
import secrets
from collections.abc import Callable
from pathlib import Path

from athena.core import git_sync

from . import format as fmt
from . import store

Verifier = Callable[[str, str, str], object]
EVENT_TYPES = ("archive", "demote", "supersede")


def _ledger() -> Path:
    return store.state_folder() / "trust.jsonl"


def _local_events() -> Path:
    return store.state_folder() / "local-events.jsonl"


def trusted_here() -> set[tuple[str, str]]:
    return {(str(row.get("id")), str(row.get("sha256"))) for row in store.read_lines(_ledger())}


def trust_here(entry_id: str, sha: str) -> None:
    store.append_line(_ledger(), {"id": entry_id, "sha256": sha, "at": fmt.timestamp()})


def event_hash(event: dict) -> str:
    body = {key: value for key, value in event.items() if key != "sig"}
    return hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def new_event(kind: str, target: str, **extra: str) -> dict:
    return {
        "schema": "athena.event/1",
        "type": kind,
        "target": target,
        "at": fmt.timestamp(),
        "nonce": secrets.token_hex(4),
        **extra,
    }


def signed_as(event: dict) -> tuple[str, str]:
    """What an event's signature covers. The type is in it, so a trust signature can't be reused."""
    return f"{event.get('type')}:{event.get('target')}", event_hash(event)


def made_here() -> set[str]:
    return {str(row.get("sha256")) for row in store.read_lines(_local_events())}


def mark_made_here(event: dict) -> None:
    store.append_line(_local_events(), {"sha256": event_hash(event)})


def valid_signature(verifier: Verifier | None, subject: str, sha: str, signature: object) -> bool:
    if verifier is None or not isinstance(signature, str) or not signature:
        return False
    return bool(verifier(subject, sha, signature))


# Repositories.


def _repos_file() -> Path:
    return store.state_folder() / "repos.json"


def _repos() -> list[dict]:
    try:
        data = json.loads(_repos_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    rows = data.get("repos") if isinstance(data, dict) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def root_commit(repo: Path) -> str:
    # Without its own .git, Git would answer for a repository further up.
    if not os.path.lexists(repo / ".git"):
        return ""
    return git_sync.repo_root_commit(repo) or ""


def _init_id(repo: Path) -> str:
    """For a project without a commit yet: a random name kept in its library."""
    library = store.in_repo(repo)
    try:
        found = store.read(library, "library.json", 4096)
        value = json.loads(found).get("init_id", "")
    except (ValueError, AttributeError):
        return ""
    return f"init:{value}" if isinstance(value, str) and value else ""


def repo_trusted(repo: Path) -> bool:
    repo = store.main_repo(repo)
    path = os.path.realpath(repo)
    recorded = {row.get("id") for row in _repos() if row.get("path") == path}
    if not recorded:
        return False
    return bool(recorded & ({root_commit(repo), _init_id(repo)} - {""}))


def trust_repo(repo: Path) -> str:
    repo = store.main_repo(repo)
    library = store.in_repo(repo)
    identity = root_commit(repo) or _init_id(repo)
    if not identity:
        data = json.dumps({"init_id": secrets.token_hex(16)}).encode()
        store.create(library, Path("library.json"), data + b"\n")
        identity = _init_id(repo)
    path = os.path.realpath(repo)
    rows = [row for row in _repos() if row.get("path") != path]
    rows.append({"path": path, "id": identity, "at": fmt.timestamp()})
    temp = _repos_file().with_name(f".repos.{secrets.token_hex(4)}")
    handle = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as output:
        json.dump({"repos": rows}, output, indent=1)
    os.replace(temp, _repos_file())
    return identity
