"""Which machines you enrolled, and where check-ins go. Only you add to either."""

import json
import os
from pathlib import Path

from athena.core import settings
from athena.domains.fleet.topology import NODE_ID


def config_file() -> Path:
    return settings.config_dir() / "fleet.json"


def repo_dir() -> Path:
    """A small Git repository holding the newest check-in of each machine, and no history."""
    return settings.state_dir() / "fleet" / "checkins.git"


def incoming_dir() -> Path:
    return settings.data_dir() / "fleet" / "incoming"


def done_dir() -> Path:
    return settings.data_dir() / "fleet" / "done"


def _load() -> dict:
    try:
        data = json.loads(config_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save(data: dict) -> None:
    file = config_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    temporary = file.with_name(f".{file.name}.tmp")
    temporary.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, file)


def enrolled() -> set[str]:
    found = _load().get("enrolled")
    return {
        item
        for item in (found if isinstance(found, list) else [])
        if isinstance(item, str) and NODE_ID.fullmatch(item)
    }


def set_enrolled(ids: set[str]) -> None:
    _save({**_load(), "enrolled": sorted(ids)})


def remote() -> str:
    found = _load().get("remote")
    return found if isinstance(found, str) else ""


def set_remote(url: str) -> None:
    _save({**_load(), "remote": url})
