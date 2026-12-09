"""The hosts you've confirmed you're allowed to test. Nothing outside them is ever contacted.

Kept in ~/.config/athena/web-scope.json. A host covers all of its ports, since CTF challenges
often run several services on one machine.
"""

import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from athena.core import settings

_HOST = re.compile(
    r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*|\[[0-9a-f:.]+\]"
)


class ScopeError(Exception):
    """A host isn't in scope, or isn't a valid host."""


def scope_file() -> Path:
    return settings.config_dir() / "web-scope.json"


def host_of(url_or_host: str) -> str:
    """The lowercase host name of a URL or a bare host, without a port."""
    text = url_or_host.strip()
    if "://" not in text:
        text = f"http://{text}"
    try:
        host = (urlsplit(text).hostname or "").casefold().rstrip(".")
    except ValueError as exc:
        raise ScopeError(f"{url_or_host!r} isn't a valid URL or host.") from exc
    if ":" in host:
        host = f"[{host}]"
    if not host or not _HOST.fullmatch(host):
        raise ScopeError(f"{url_or_host!r} isn't a valid URL or host.")
    return host


def hosts() -> list[str]:
    try:
        data = json.loads(scope_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    found = data.get("hosts", []) if isinstance(data, dict) else []
    return sorted({item for item in found if isinstance(item, str)})


def in_scope(url: str) -> bool:
    try:
        return host_of(url) in hosts()
    except ScopeError:
        return False


def add(url_or_host: str) -> str:
    host = host_of(url_or_host)
    _save(sorted({*hosts(), host}))
    return host


def remove(url_or_host: str) -> str:
    host = host_of(url_or_host)
    current = hosts()
    if host not in current:
        raise ScopeError(f"{host} isn't in your scope.")
    _save([item for item in current if item != host])
    return host


def check(url: str) -> None:
    if not in_scope(url):
        raise ScopeError(
            f"{host_of(url)} isn't in your scope, so Athena won't contact it. Only add hosts "
            "you're allowed to test, like a CTF's challenge servers."
        )


def _save(items: list[str]) -> None:
    file = scope_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    temp = file.with_name(f".{file.name}.tmp")
    temp.write_text(json.dumps({"hosts": items}, indent=1), encoding="utf-8")
    os.replace(temp, file)
