"""Runs recipe scripts inside a bubblewrap sandbox, so a malicious challenge file can't do harm.

Challenge files are never run on purpose. But tools like binwalk or exiftool have had bugs that let
a crafted file run code, so every recipe runs as if that might happen:

- No network, and new user, process, IPC and hostname namespaces.
- Only the system's programs and libraries, read-only. Your home folder isn't there at all.
- The challenge file is the only file of yours inside, and it's read-only.
- A scratch folder that's thrown away afterwards.
- Limits on time, CPU, memory and file size. Everything inside dies when the recipe ends or
  Athena exits.

Without bubblewrap, Athena doesn't run recipes. It only shows them as commands to try.
"""

import functools
import os
import re
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from athena.core import wordlists

CHALLENGE_DIR = "/challenge"
WORK_DIR = "/work"
DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 300
MAX_OUTPUT_BYTES = 256 * 1024
MEMORY_KB = 2 * 1024 * 1024
MAX_FILE_KB = 256 * 1024
_SYSTEM_DIRS = ("usr", "bin", "sbin", "lib", "lib32", "lib64", "etc", "opt")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class RunResult:
    output: str
    exit_code: int | None  # None if it was stopped or timed out.
    timed_out: bool = False
    truncated: bool = False


@functools.cache
def available() -> bool:
    """Whether bubblewrap is installed and allowed to make a sandbox here."""
    if shutil.which("bwrap") is None:
        return False
    try:
        check = subprocess.run(
            [*_bwrap_arguments(None), "true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return check.returncode == 0


def inside_path(file: Path) -> str:
    """Where the challenge file appears inside the sandbox. The name is kept for tools that care."""
    name = _SAFE_NAME.sub("_", file.name).lstrip(".") or "file"
    return f"{CHALLENGE_DIR}/{name}"


CONTEXT_DIR = "/context"


def run(
    script: str,
    file: Path,
    timeout: int = DEFAULT_TIMEOUT,
    stop: threading.Event | None = None,
    extra: dict[str, bytes] | None = None,
) -> RunResult:
    """Run a bash script in the sandbox, with the file read-only at inside_path(file).

    file can also be a folder, like a git repository. extra adds small files of Athena's own,
    read-only in /context, such as words from the challenge to try as passwords.
    """
    timeout = max(1, min(timeout, MAX_TIMEOUT))
    limits = f"ulimit -t {timeout} -v {MEMORY_KB} -f {MAX_FILE_KB} -c 0 2>/dev/null\n"
    with tempfile.TemporaryDirectory(prefix="athena-context-") as context:
        binds = []
        for name, content in (extra or {}).items():
            source = Path(context) / Path(name).name
            source.write_bytes(content)
            binds += ["--ro-bind", str(source), f"{CONTEXT_DIR}/{source.name}"]
        if binds:
            binds = ["--dir", CONTEXT_DIR, *binds]
        command = [*_bwrap_arguments(file), *binds, "bash", "--noprofile", "--norc", "-c"]
        return _run(command + [limits + script], timeout, stop)


def _run(command: list[str], timeout: int, stop: threading.Event | None) -> RunResult:
    with tempfile.TemporaryFile() as output:
        # Output goes to a file, not a pipe, so a noisy tool can't fill memory. ulimit -f caps it.
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        timed_out = stopped = False
        try:
            remaining = float(timeout)
            while True:
                try:
                    process.wait(timeout=min(0.1, remaining))
                    break
                except subprocess.TimeoutExpired:
                    remaining -= 0.1
                    if stop is not None and stop.is_set():
                        stopped = True
                    elif remaining <= 0:
                        timed_out = True
                    else:
                        continue
                    process.kill()
                    process.wait()
                    break
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        output.seek(0)
        data = output.read(MAX_OUTPUT_BYTES + 1)
    truncated = len(data) > MAX_OUTPUT_BYTES
    text = data[:MAX_OUTPUT_BYTES].decode("utf-8", "replace")
    exit_code = None if (timed_out or stopped) else process.returncode
    return RunResult(text, exit_code, timed_out, truncated)


def _bwrap_arguments(file: Path | None) -> list[str]:
    arguments = [
        "bwrap",
        "--unshare-all",  # No network, and its own users, processes, IPC and hostname.
        "--die-with-parent",
        "--new-session",  # Stops the sandbox typing into Athena's terminal.
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "--setenv",
        "HOME",
        WORK_DIR,
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "TERM",
        "dumb",
        "--setenv",
        "NO_COLOR",
        "1",
    ]
    for name in _SYSTEM_DIRS:
        path = Path("/") / name
        if path.is_symlink():
            arguments += ["--symlink", os.readlink(path), str(path)]
        elif path.is_dir():
            arguments += ["--ro-bind", str(path), str(path)]
    arguments += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        WORK_DIR,
        "--chdir",
        WORK_DIR,
    ]
    # Wordlists are data the recipes may read, so they're there too, read-only.
    arguments += ["--ro-bind-try", str(wordlists.root()), wordlists.SANDBOX_DIR]
    if file is not None:
        arguments += ["--dir", CHALLENGE_DIR, "--ro-bind", str(file), inside_path(file)]
    return arguments
