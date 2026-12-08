"""Runs the few read-only commands that system checks use, and nothing else.

System checks can't use the recipe sandbox, since it hides the very system they look at. So they
have their own rule: only exact commands from a reviewed list. No shell, no root, no input, with
time and output limits. A check can never run a command built from text it read somewhere.
"""

import os
import shutil
import subprocess
from dataclasses import dataclass

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 30
# Plain and fixed, so results don't depend on the language or a pager.
_ENVIRONMENT = {"LC_ALL": "C", "TZ": "UTC", "NO_COLOR": "1", "PAGER": "cat", "SYSTEMD_PAGER": ""}
ALLOWED: frozenset[tuple[str, ...]] = frozenset(
    {
        ("systemd-analyze", "time", "--no-pager"),
        ("systemd-analyze", "blame", "--no-pager", "--json=short"),
        ("systemd-analyze", "critical-chain", "--no-pager"),
    }
)


class NotAllowed(Exception):
    """A check asked for a command that isn't on the list. This is a bug in Athena."""


@dataclass(frozen=True)
class ProbeResult:
    argv: tuple[str, ...]
    stdout: str = ""
    exit_code: int | None = None
    failure: str = ""  # missing_program, timeout or failed. Empty if it worked.
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return not self.failure


def run(argv: tuple[str, ...], timeout: int = DEFAULT_TIMEOUT) -> ProbeResult:
    if argv not in ALLOWED:
        raise NotAllowed(" ".join(argv))
    if shutil.which(argv[0]) is None:
        return ProbeResult(argv, failure="missing_program")
    try:
        done = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            env={**os.environ, **_ENVIRONMENT},
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ProbeResult(argv, failure="timeout")
    except OSError:
        return ProbeResult(argv, failure="failed")
    text = done.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", "replace")
    truncated = len(done.stdout) > MAX_OUTPUT_BYTES
    failure = "" if done.returncode == 0 else "failed"
    return ProbeResult(argv, text, done.returncode, failure, truncated)
