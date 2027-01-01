"""Small preferences, like the colour scheme, in ~/.config/athena/settings.json."""

import json
import os
from pathlib import Path


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "athena"


def data_dir() -> Path:
    """Where Athena keeps what it makes for you: wordlists, history, progress, saved files."""
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "athena"


def state_dir() -> Path:
    """Where Athena keeps what it records about its own runs, like the agent output log."""
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "athena"


def cache_dir() -> Path:
    """What can be rebuilt, and is safe to delete."""
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "athena"


def settings_file() -> Path:
    return config_dir() / "settings.json"


def load() -> dict:
    try:
        data = json.loads(settings_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def get(key: str, default=None):
    return load().get(key, default)


def set_value(key: str, value) -> None:
    """Save one setting. A settings file that can't be written never stops Athena."""
    data = load()
    data[key] = value
    file = settings_file()
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        temp = file.with_name(f".{file.name}.tmp")
        temp.write_text(json.dumps(data, indent=1), encoding="utf-8")
        os.replace(temp, file)
    except OSError:
        pass
