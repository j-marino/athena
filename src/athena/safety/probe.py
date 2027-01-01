"""Runs the few read-only commands that system checks use, and nothing else.

System checks can't use the recipe sandbox, since it hides the very system they look at. So they
have their own rule: only exact commands from a reviewed list. No shell, no root, no input, with
time and output limits. A check can never run a command built from text it read somewhere.
"""

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 30
# Plain and fixed, so results don't depend on the language or a pager.
# The newest warnings and errors of this boot, as JSON, for `athena system journal`.
JOURNAL_WARNINGS_ARGV = (
    "journalctl",
    "-b",
    "-p",
    "warning",
    "-r",
    "-n",
    "4000",
    "-o",
    "json",
    "--output-fields=PRIORITY,SYSLOG_IDENTIFIER,_COMM,MESSAGE,__REALTIME_TIMESTAMP",
    "--no-pager",
)
# Commands whose answer is bigger than usual. What goes over is cut, and marked as truncated.
OUTPUT_CAPS: dict[tuple[str, ...], int] = {JOURNAL_WARNINGS_ARGV: 8 * 1024 * 1024}
_ENVIRONMENT = {
    "LC_ALL": "C",
    "TZ": "UTC",
    "NO_COLOR": "1",
    "PAGER": "cat",
    "SYSTEMD_PAGER": "",
    "MANWIDTH": "200",
}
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
        ("journalctl", "--disk-usage"),
        ("systemctl", "is-enabled", "fstrim.timer"),
        ("lsblk", "-dno", "NAME,ROTA,TYPE"),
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
        JOURNAL_WARNINGS_ARGV,
    }
)
# Recon's commands (docs/recon-plan.md, 9.4), each with how long it may take. Each only reads what
# the machine already knows: nothing here scans a network, rescans Wi-Fi or starts Bluetooth
# discovery. `bluetoothctl` is left out on purpose, since it hung for over two minutes with the
# Bluetooth service stopped. Each took under 0.1 s when measured.
RECON_TIMEOUT = 10
RECON: dict[tuple[str, ...], int] = {
    ("ss", "-H", "-tunae"): RECON_TIMEOUT,
    ("ss", "-H", "-tunap"): RECON_TIMEOUT,
    ("ip", "-j", "-6", "route", "show", "default"): RECON_TIMEOUT,
    ("ip", "-d", "-j", "link", "show"): RECON_TIMEOUT,
    ("ip", "-j", "neigh"): RECON_TIMEOUT,
    ("resolvectl", "status"): RECON_TIMEOUT,
    (
        "nmcli",
        "-t",
        "-f",
        "IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN,FREQ",
        "device",
        "wifi",
        "list",
        "--rescan",
        "no",
    ): RECON_TIMEOUT,
    # Counts only. There's no NAME field, so the places you've been never reach Athena.
    ("nmcli", "-t", "-f", "TYPE,AUTOCONNECT", "connection", "show"): RECON_TIMEOUT,
    ("boltctl", "list"): RECON_TIMEOUT,
    ("systemctl", "is-active", "usbguard"): RECON_TIMEOUT,
    ("systemctl", "is-enabled", "usbguard"): RECON_TIMEOUT,
    # Whether Bluetooth starts at boot, so recon can offer to keep it off for good.
    ("systemctl", "is-enabled", "bluetooth"): RECON_TIMEOUT,
    ("gsettings", "get", "org.gnome.desktop.media-handling", "automount"): RECON_TIMEOUT,
    ("gsettings", "get", "org.gnome.desktop.media-handling", "automount-open"): RECON_TIMEOUT,
    ("gsettings", "get", "org.gnome.desktop.media-handling", "autorun-never"): RECON_TIMEOUT,
    (
        "journalctl",
        "-k",
        "-b",
        "-o",
        "cat",
        "--no-pager",
        "-g",
        "usb [0-9.-]+: (New USB device found|new .*USB device)",
    ): 15,
    # R3: listeners only, with their units, so the overview can name what owns an open port
    # without ever seeing a remote address. And the ports the firewall's default zone lets in,
    # which on Fedora Workstation is every port from 1025 up.
    ("ss", "-H", "-tulne"): RECON_TIMEOUT,
    ("firewall-cmd", "--list-ports"): RECON_TIMEOUT,
    # Network discovery: this machine's own addresses and the links they're on, so a scope can only
    # be a network it's directly connected to (`athena recon network scope add`).
    ("ip", "-j", "addr", "show"): RECON_TIMEOUT,
    ("ip", "-j", "route", "show"): RECON_TIMEOUT,
}
ALLOWED = ALLOWED | frozenset(RECON)
# How long a command may take when its caller doesn't say. Anything not listed gets DEFAULT_TIMEOUT.
TIMEOUTS: dict[tuple[str, ...], int] = dict(RECON)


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
        # USBGuard's devices and rules, which only root may read (docs/recon-plan.md, 3.1).
        ("usbguard", "list-devices"),
        ("usbguard", "list-rules"),
    }
)
_PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,60}")
_ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}\$?")


def run(argv: tuple[str, ...], timeout: int | None = None) -> ProbeResult:
    if argv not in ALLOWED:
        raise NotAllowed(" ".join(argv))
    return _execute(argv, timeout or TIMEOUTS.get(argv, DEFAULT_TIMEOUT))


# What dnf is asked, from its existing cache only. -C stops it using the network.
DNF_QUERIES: dict[str, tuple[str, ...]] = {
    "security": ("advisory", "list", "--security", "--updates"),
    "upgrades": ("check-upgrade",),
    "unneeded": ("repoquery", "--unneeded"),
    "extras": ("repoquery", "--extras"),
    "duplicates": ("repoquery", "--duplicates"),
    "check": ("check",),
}
_DNF_TIMEOUTS = {"check": 180}


def run_dnf(query: str) -> ProbeResult:
    """Ask dnf something from a fixed list.

    It would otherwise write to, and rotate, your ~/.local/state/dnf5.log each time. Its log goes to
    a private folder that's thrown away, so asking it leaves nothing changed. As a normal user it
    also has no cache of its own, so it's pointed at the system's, which it only reads.
    """
    with tempfile.TemporaryDirectory(prefix="athena-dnf-") as logs:
        argv = (
            "dnf",
            "-C",
            "-q",
            "--setopt=cachedir=/var/cache/libdnf5",
            f"--setopt=logdir={logs}",
            *DNF_QUERIES[query],
        )
        result = _execute(argv, _DNF_TIMEOUTS.get(query, DEFAULT_TIMEOUT))
    # The folder's name changes every time, and means nothing to anyone reading a report.
    clean = (*argv[:4], "--setopt=logdir=(temporary)", *argv[5:])
    return ProbeResult(clean, result.stdout, result.exit_code, result.failure, result.truncated)


def notify(title: str, body: str) -> None:
    """A desktop notification. Callers pass fixed text, not anything read from your system."""
    if shutil.which("notify-send"):
        _execute(("notify-send", "--app-name=Athena", "--", title, body), 5)


def valid_program(name: str) -> bool:
    """A bare program name. Never a path, since man would read any file it's pointed at."""
    return bool(_PROGRAM.fullmatch(name))


def read_manual(name: str) -> str:
    """A program's manual page as plain text. Reading its page never runs the program."""
    if not valid_program(name):
        return ""
    result = _execute(("man", "-P", "cat", name), 10)
    return result.stdout if result.ok else ""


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
    cap = OUTPUT_CAPS.get(argv, MAX_OUTPUT_BYTES)
    text = done.stdout[:cap].decode("utf-8", "replace")
    truncated = len(done.stdout) > cap
    failure = "" if done.returncode == 0 else "failed"
    return ProbeResult(argv, text, done.returncode, failure, truncated)
