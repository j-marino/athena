"""What you've solved. Never what you typed."""

import json
import os
from datetime import date
from pathlib import Path

from athena.core import settings

FORMAT = 1


def progress_file() -> Path:
    return settings.data_dir() / "games" / "progress.json"


def load() -> dict:
    try:
        data = json.loads(progress_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    levels = data.get("levels") if isinstance(data, dict) else None
    return levels if isinstance(levels, dict) else {}


def _save(levels: dict) -> None:
    file = progress_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    temporary = file.with_name(f".{file.name}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump({"format": FORMAT, "levels": levels}, output, indent=1)
    os.replace(temporary, file)


def mark_solved(level_id: str, revision: int, hints_used: int) -> None:
    levels = load()
    levels[level_id] = {
        "solved": date.today().isoformat(),
        "revision": revision,
        "hints": hints_used,
    }
    _save(levels)


def forget(level_ids: list[str]) -> None:
    """Clear these levels from your record. Nothing else in it changes."""
    levels = load()
    for level_id in level_ids:
        levels.pop(level_id, None)
    _save(levels)


def is_solved(level_id: str) -> bool:
    return level_id in load()
