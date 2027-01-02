"""Running Git so that a repository, or an address someone gave, can't run programs.

Hooks, the file monitor and the `ext::` transport are off, Git never asks for a password, and SSH
only talks to hosts it already knows. Arguments are always a list, never a shell line.
"""

import os
import re
import subprocess
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import unquote

SSH_COMMAND = "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10"
_BARE = re.compile(r"(?im)^\s*bare\s*=\s*true\s*$")
_HELPER = re.compile(r"^[A-Za-z0-9+.-]+::")


class UnsafeRemote(ValueError):
    """An address Git shouldn't be given."""


def validate_remote_url(url: str) -> str:
    """The address, unchanged, or UnsafeRemote if Git could read part of it as an instruction."""
    if not url or url != url.strip():
        raise UnsafeRemote("The address is empty, or has spaces around it.")
    if any(unicodedata.category(char) in ("Cc", "Cf") for char in url):
        raise UnsafeRemote("The address holds control characters.")
    if url.startswith("-"):
        raise UnsafeRemote("An address can't start with a dash.")
    if _HELPER.match(url):
        raise UnsafeRemote("Helper addresses, like ext::, can run programs.")
    # The host part of ssh://user@host/path, or of user@host:path.
    if "://" in url:
        authority = url.split("://", 1)[1].split("/", 1)[0]
    else:
        head = url.split("/", 1)[0]
        authority = head.rsplit(":", 1)[0] if ":" in head else ""
    if any(part.startswith("-") for part in unquote(authority).split("@")):
        raise UnsafeRemote("A user or host can't start with a dash.")
    return url


def is_local_bare_repo(path: str | Path) -> bool:
    folder = Path(path)
    try:
        if not ((folder / "HEAD").is_file() and (folder / "objects").is_dir()):
            return False
        if not (folder / "refs").is_dir():
            return False
        config = (folder / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(_BARE.search(config))


def _environment(extra: Mapping[str, str] | None) -> dict[str, str]:
    # No inherited GIT_ setting can point Git elsewhere or add configuration.
    kept = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    return {
        **kept,
        **(extra or {}),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_SSH_COMMAND": SSH_COMMAND,
        "GIT_PAGER": "cat",
    }


def command(args: Sequence[str], allow_file_protocol: bool = False) -> list[str]:
    return [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        f"protocol.file.allow={'user' if allow_file_protocol else 'never'}",
        *args,
    ]


def _run(
    argv: list[str], folder: str | Path, env: Mapping[str, str] | None, timeout: int
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv,
            cwd=folder,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_environment(env),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", "git took too long")
    except OSError as exc:
        return subprocess.CompletedProcess(argv, 127, "", str(exc))


def _local_path(url: str) -> str | None:
    """The folder an address names on this machine, or None if it's somewhere else."""
    if url.startswith("file://"):
        return url.removeprefix("file://")
    if "://" in url or ":" in url.split("/", 1)[0]:
        return None
    return url


def _only_bare_folders(folder: str | Path, args: Sequence[str]) -> bool:
    """True if every local repository this call could talk to is a bare one that exists."""
    found = []
    for arg in args:
        local = _local_path(arg)
        if (
            arg.startswith("file://")
            or local
            and os.path.isabs(local)
            and os.path.isdir(local)
            and os.listdir(local)
        ):
            found.append(local)
    listed = _run(
        command(["config", "--get-regexp", r"^remote\..*\.(url|pushurl)$"]), folder, None, 10
    )
    for line in listed.stdout.splitlines():
        _key, _space, url = line.partition(" ")
        local = _local_path(url)
        if local is not None:
            found.append(local)
    return bool(found) and all(is_local_bare_repo(Path(folder, item)) for item in found)


def run_git(
    repo_dir: str | Path,
    args: Sequence[str],
    *,
    allow_file_protocol: bool = False,
    env: Mapping[str, str] | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    """Run Git in a folder. `allow_file_protocol` only takes effect for local bare repositories."""
    allow = allow_file_protocol and _only_bare_folders(repo_dir, args)
    return _run(command(args, allow), repo_dir, env, timeout)


def said(repo_dir: str | Path, *args: str) -> str | None:
    """What Git prints for a question, or None if it can't say."""
    try:
        done = run_git(repo_dir, args)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def repo_root_commit(path: str | Path) -> str | None:
    """The first commit of the repository, which stays the same across clones. None if no repo."""
    done = run_git(path, ["--no-replace-objects", "rev-list", "--max-parents=0", "HEAD"])
    roots = sorted(done.stdout.split())
    return roots[0] if done.returncode == 0 and roots else None
