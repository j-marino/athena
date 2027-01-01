"""A file to share when asking for help: what Athena saw, with personal details taken out.

It stays on your machine until you choose to share it, so read it first. Redaction works by listing
what's known to be personal and matching common shapes, so it can miss something unusual.
"""

import json
import os
import platform
import re
import stat
from pathlib import Path

from athena import __version__
from athena.core import parsing, parts, sandbox
from athena.core.terminal import redact
from athena.domains.system.overview import activity as attempts
from athena.domains.system.overview import collect, rules

SCHEMA = "athena.debug-bundle/0"
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_MAC = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/=]+")
_SSH_USER_HOST = re.compile(r"\b[\w.-]+@[\w.-]+\b")
# These hold your account list, logs and the like. They're summarised by the findings, so the raw
# output is left out rather than trusted to redaction. "bluetooth" is BlueZ's raw reply, which
# holds the names and addresses of every device it remembers, other people's included.
_LEFT_OUT = frozenset(
    {
        "bluetooth",
        "passwd",
        "group",
        "who",
        "log_ssh",
        "log_ssh_deb",
        # Firewall rules can carry comments naming people and places.
        "nft_ruleset",
        "log_sudo",
        "log_firewall",
        "connections",
        "memory_by_program",
    }
)


def _personal_words(snapshot: dict) -> list[str]:
    """Names that are personal on this machine, longest first so none is left half replaced."""
    words = {str(Path.home()), Path.home().name, platform.node(), str(snapshot.get("user", ""))}
    for line in snapshot["sources"].get("passwd", {}).get("stdout", "").splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[2].isdecimal() and int(fields[2]) >= 1000:
            words.add(fields[0])
    for line in snapshot["sources"].get("connections", {}).get("stdout", "").splitlines():
        name = parsing.nmcli_unescape(parsing.nmcli_fields(line)[0])
        words.add(name)
    words.update(snapshot.get("trusted_networks", []))
    tried = attempts.ssh_attempts(attempts.ssh_log(snapshot))
    words.update(tried[1])
    words.update(user for _method, user, _address in tried[2])
    for key in snapshot.get("authorized_keys") or []:
        words.add(str(key.get("comment", "")))
    return sorted((word for word in words if len(word) >= 3), key=len, reverse=True)


def clean(text: str, words: list[str]) -> str:
    for word in words:
        text = text.replace(word, "(personal)")
    for pattern, label in (
        (_MAC, "(mac)"),
        (_EMAIL, "(email)"),
        (_SSH_USER_HOST, "(user@host)"),
        (_IPV4, "(address)"),
        (_IPV6, "(address)"),
        (_FINGERPRINT, "(key)"),
    ):
        text = pattern.sub(label, text)
    return redact(text)


def _clean_all(value, words):
    if isinstance(value, str):
        return clean(value, words)
    if isinstance(value, list | tuple):
        return [_clean_all(item, words) for item in value]
    if isinstance(value, dict):
        return {clean(str(key), words): _clean_all(item, words) for key, item in value.items()}
    return value


def about_athena() -> dict:
    found = parts.installed()
    return {
        "version": __version__,
        "python": platform.python_version(),
        "parts": [part.name for part in found.parts],
        "part_failures": found.failures,
        "sandbox": sandbox.available(),
    }


def build(snapshot: dict) -> dict:
    """Everything in the bundle. All of it is cleaned, so nothing is missed by being nested."""
    words = _personal_words(snapshot)
    report = rules.report(snapshot, (), __version__)
    sources = {
        name: {
            "argv": source.get("argv", []),
            "exit_code": source.get("exit_code"),
            "failure": source.get("failure", ""),
            "stdout": "(left out)" if name in _LEFT_OUT else source.get("stdout", ""),
        }
        for name, source in snapshot["sources"].items()
    }
    return _clean_all(
        {
            "schema": SCHEMA,
            "athena": about_athena(),
            "host": snapshot["host"],
            "report": report.to_dict(),
            "sources": sources,
            "files": {k: v for k, v in snapshot["files"].items() if k != "nsswitch"},
        },
        words,
    )


def write(file: Path, snapshot: dict | None = None) -> Path:
    """Save it, readable only by you, and never over a file that's already there."""
    data = build(snapshot or collect.collect())
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(file, flags, stat.S_IRUSR | stat.S_IWUSR), "w") as output:
        json.dump(data, output, indent=1, sort_keys=True)
    return file
