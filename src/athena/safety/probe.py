"""Runs the few read-only commands that system checks use, and nothing else.

System checks can't use the recipe sandbox, since it hides the very system they look at. So they
have their own rule: only exact commands from a reviewed list. No shell, no root, no input, with
time and output limits. A check can never run a command built from text it read somewhere.
"""

import os
import re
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
        ("systemctl", "is-active", "sshd"),
        ("systemctl", "is-enabled", "sshd"),
        ("systemctl", "is-active", "bluetooth"),
        ("systemctl", "--failed", "--output=json", "--no-pager"),
        ("systemctl", "--user", "--failed", "--output=json", "--no-pager"),
        ("ss", "-H", "-tuln"),
        ("firewall-cmd", "--state"),
        ("firewall-cmd", "--list-services"),
        ("ufw", "status"),
        ("getent", "passwd"),
        ("getent", "group"),
        ("sudo", "-n", "-l"),
        ("who",),
        ("nmcli", "-t", "-f", "NAME,TYPE,DEVICE,STATE", "connection", "show", "--active"),
        ("nmcli", "-t", "-f", "IN-USE,SECURITY", "device", "wifi", "list", "--rescan", "no"),
        ("ip", "-j", "route", "show", "default"),
        ("resolvectl", "dns"),
        (
            "busctl",
            "--json=short",
            "call",
            "org.bluez",
            "/",
            "org.freedesktop.DBus.ObjectManager",
            "GetManagedObjects",
        ),
        ("rfkill", "-J"),
        ("getenforce",),
        ("aa-enabled",),
        ("mokutil", "--sb-state"),
        ("lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINTS"),
        ("df", "--output=target,pcent", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs"),
        ("timedatectl", "show", "-p", "NTPSynchronized"),
        ("uname", "-r"),
        ("rpm", "-q", "--last", "kernel"),
        ("powerprofilesctl", "get"),
        ("ps", "-eo", "rss=,comm=", "--sort=-rss"),
        ("journalctl", "-k", "-b", "-o", "cat", "--no-pager", "-g", "Out of memory|oom-kill"),
        (
            "journalctl",
            "-u",
            "sshd",
            "--since",
            "-7d",
            "-o",
            "cat",
            "--no-pager",
            "-g",
            "Failed |Invalid user|Accepted ",
        ),
        (
            "journalctl",
            "_COMM=sudo",
            "--since",
            "-7d",
            "-o",
            "cat",
            "--no-pager",
            "-g",
            "authentication failure|incorrect password|NOT in sudoers",
        ),
        ("firewall-cmd", "--get-log-denied"),
        (
            "journalctl",
            "-k",
            "--since",
            "-7d",
            "-o",
            "cat",
            "--no-pager",
            "-g",
            "(REJECT|DROP).*SRC=",
        ),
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


# Only `athena collect` uses these, when a person runs it with sudo. `sudo -l -U NAME` also appears
# there, with a checked account name.
ROOT_ALLOWED: frozenset[tuple[str, ...]] = frozenset(
    {
        ("sshd", "-T"),
        ("ss", "-H", "-tulnp"),
    }
)
_ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}\$?")


def run(argv: tuple[str, ...], timeout: int = DEFAULT_TIMEOUT) -> ProbeResult:
    if argv not in ALLOWED:
        raise NotAllowed(" ".join(argv))
    return _execute(argv, timeout)


def run_as_root(argv: tuple[str, ...], timeout: int = DEFAULT_TIMEOUT) -> ProbeResult:
    """For `athena collect` only: a fixed list, plus the sudo rules of a checked account name."""
    named = len(argv) == 4 and argv[:3] == ("sudo", "-l", "-U") and _ACCOUNT.fullmatch(argv[3])
    if argv not in ROOT_ALLOWED and not named:
        raise NotAllowed(" ".join(argv))
    return _execute(argv, timeout)


def _execute(argv: tuple[str, ...], timeout: int) -> ProbeResult:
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
