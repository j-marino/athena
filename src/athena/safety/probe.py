"""Runs the few read-only commands that system checks use, and nothing else.

System checks can't use the recipe sandbox, since it hides the very system they look at. So they
have their own rule: only exact commands from a reviewed list. No shell, no root, no input, with
time and output limits. A check can never run a command built from text it read somewhere.
"""

import os
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from athena.contract import argv

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 30
_CHUNK = 64 * 1024
_STDERR_KEPT = 4096
# Admin tools like sshd, nft and ufw live in sbin, which a normal user's PATH may not have.
_SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_PERMISSION = re.compile(
    rb"permission denied|operation not permitted|must be root|need to be root|are you root"
    rb"|insufficient privileges",
    re.IGNORECASE,
)
_UNAVAILABLE = re.compile(
    rb"name is not activatable|serviceunknown|namehasnoowner|not provided by any \.service"
    rb"|failed to connect to (?:system )?bus|could not connect to bus",
    re.IGNORECASE,
)


def _search_path(current: str) -> str:
    parts = [*current.split(os.pathsep), *_SYSTEM_PATH.split(os.pathsep)]
    return os.pathsep.join(dict.fromkeys(part for part in parts if part))


# Plain and fixed, so results don't depend on the language or a pager.
# The newest warnings and errors of this boot, as JSON, for `athena system journal`.
JOURNAL_WARNINGS_ARGV = argv(
    "journalctl -b -p warning -r -n 4000 -o json "
    "--output-fields=PRIORITY,SYSLOG_IDENTIFIER,_COMM,MESSAGE,__REALTIME_TIMESTAMP --no-pager"
)
# Storage checks (`athena system storage`): unprivileged reads of UDisks2, mounts, space and logs.
UDISKS_OBJECTS_ARGV = argv(
    "busctl --json=short call org.freedesktop.UDisks2 /org/freedesktop/UDisks2 "
    "org.freedesktop.DBus.ObjectManager GetManagedObjects"
)
FINDMNT_VERIFY_ARGV = ("findmnt", "--verify")
DF_STORAGE_ARGV = (
    "df",
    "-B1",
    "-l",
    "--output=fstype,size,used,avail,pcent,itotal,iused,iavail,ipcent,target",
    "-x",
    "tmpfs",
    "-x",
    "devtmpfs",
    "-x",
    "squashfs",
    "-x",
    "efivarfs",
    "-x",
    "overlay",
)
JOURNAL_IO_ERRORS_ARGV = argv(
    "journalctl -k -b -o cat --no-pager -g "
    "'I/O error|blk_update_request|blk_print_req_error|Remounting filesystem read-only"
    "|Forced readonly|BTRFS error|BTRFS: error|EXT4-fs error|XFS.*Shutting down"
    "|XFS.*I/O error|nvme.*I/O error|nvme.*resetting controller"
    "|ata[0-9].*(failed command|hard resetting link|DRDY ERR)'"
)
# Unit properties read in one pass by `athena system services` (org.freedesktop.systemd1(5)).
UNIT_PROPERTIES = (
    "Id,Description,LoadState,ActiveState,SubState,UnitFileState,"
    "Result,ExecMainCode,ExecMainStatus,NRestarts,NeedDaemonReload,"
    "Triggers,TriggeredBy,LastTriggerUSec,LastTriggerUSecMonotonic,"
    "NextElapseUSecRealtime,Listen"
)
SYSTEM_UNITS_SHOW_ARGV = (
    "systemctl",
    "show",
    "--type=service,timer,socket,mount,path,swap,automount,target,scope",
    "--all",
    "--no-pager",
    "-p",
    UNIT_PROPERTIES,
)
USER_UNITS_SHOW_ARGV = (
    "systemctl",
    "--user",
    "show",
    "--type=service,timer,socket,mount,path,target,scope",
    "--all",
    "--no-pager",
    "-p",
    UNIT_PROPERTIES,
)
SYSTEM_ENABLED_TIMERS_ARGV = (
    "systemctl",
    "list-unit-files",
    "--type=timer",
    "--state=enabled,enabled-runtime",
    "--output=json",
    "--no-pager",
)
USER_ENABLED_TIMERS_ARGV = (
    "systemctl",
    "--user",
    "list-unit-files",
    "--type=timer",
    "--state=enabled,enabled-runtime",
    "--output=json",
    "--no-pager",
)
# What changed (`athena system changes`). Times are asked for in UTC, through TZ below.
BOOTS_ARGV = ("journalctl", "--list-boots", "-o", "json", "--no-pager")
RPM_INSTALL_TIMES_ARGV = ("rpm", "-qa", "--qf", "%{INSTALLTIME} %{NAME}\\n")
FLATPAK_HISTORY_ARGV = ("flatpak", "history", "--columns=time,change,application")
_FAILED_SHOW = argv(
    "show --state=failed --all --no-pager -p Id,ActiveState,StateChangeTimestamp,FragmentPath"
)
SYSTEM_FAILED_SHOW_ARGV = ("systemctl", *_FAILED_SHOW)
USER_FAILED_SHOW_ARGV = ("systemctl", "--user", *_FAILED_SHOW)
# Commands whose answer is bigger than usual. What goes over is cut, and marked as truncated.
OUTPUT_CAPS: dict[tuple[str, ...], int] = {JOURNAL_WARNINGS_ARGV: 8 * 1024 * 1024}
_ENVIRONMENT = {
    "LC_ALL": "C",
    "TZ": "UTC",
    "NO_COLOR": "1",
    "PAGER": "cat",
    "SYSTEMD_PAGER": "",
    "MANWIDTH": "200",
    "PATH": _search_path(os.environ.get("PATH", "")),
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
        argv(
            "busctl --json=short call org.bluez / org.freedesktop.DBus.ObjectManager "
            "GetManagedObjects"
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
        argv(
            "journalctl -u sshd --since -7d -o cat --no-pager -g 'Failed |Invalid user|Accepted '"
        ),
        argv(
            "journalctl _COMM=sudo --since -7d -o cat --no-pager -g 'authentication "
            "failure|incorrect password|NOT in sudoers'"
        ),
        ("firewall-cmd", "--get-log-denied"),
        ("journalctl", "--disk-usage"),
        ("systemctl", "is-enabled", "fstrim.timer"),
        ("lsblk", "-dno", "NAME,ROTA,TYPE"),
        argv("journalctl -k --since -7d -o cat --no-pager -g '(REJECT|DROP).*SRC='"),
        JOURNAL_WARNINGS_ARGV,
        ("systemd-analyze", "blame", "--no-pager"),
        # Simulations only (-s), without locking, so nothing is installed, removed or downloaded.
        ("apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"),
        ("apt-get", "-s", "-o", "Debug::NoLocking=1", "--with-new-pkgs", "upgrade"),
        ("apt-get", "-s", "-o", "Debug::NoLocking=1", "autoremove"),
        ("apt-get", "-s", "-o", "Debug::NoLocking=1", "check"),
        ("dpkg", "--audit"),
        (
            "dpkg-query",
            "--show",
            "--showformat=${db:Status-Abbrev}\t${Package}\t${Version}\n",
            "linux-image-[0-9]*",
        ),
        ("systemctl", "is-active", "ssh"),
        ("systemctl", "is-enabled", "ssh"),
        ("systemctl", "is-active", "ssh.socket"),
        ("systemctl", "is-enabled", "ssh.socket"),
        argv("journalctl -u ssh --since -7d -o cat --no-pager -g 'Failed |Invalid user|Accepted '"),
        ("nft", "list", "ruleset"),
        ("tailscale", "status", "--json"),
        ("tailscale", "debug", "prefs"),
        UDISKS_OBJECTS_ARGV,
        FINDMNT_VERIFY_ARGV,
        DF_STORAGE_ARGV,
        JOURNAL_IO_ERRORS_ARGV,
        SYSTEM_UNITS_SHOW_ARGV,
        USER_UNITS_SHOW_ARGV,
        SYSTEM_ENABLED_TIMERS_ARGV,
        USER_ENABLED_TIMERS_ARGV,
        ("systemd-analyze", "security", "--json=short", "--no-pager"),
        BOOTS_ARGV,
        RPM_INSTALL_TIMES_ARGV,
        FLATPAK_HISTORY_ARGV,
        SYSTEM_FAILED_SHOW_ARGV,
        USER_FAILED_SHOW_ARGV,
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
    argv(
        "nmcli -t -f IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN,FREQ device wifi list --rescan no"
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
    argv(
        "journalctl -k -b -o cat --no-pager -g 'usb [0-9.-]+: (New USB device found|new .*USB "
        "device)'"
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
    # Every routing table, not only main, so a VPN's own table and routes that skip it show up
    # (`athena recon here`). Read from the kernel's tables only: nothing is sent.
    ("ip", "-j", "route", "show", "table", "all"): RECON_TIMEOUT,
    ("ip", "-j", "-6", "route", "show", "table", "all"): RECON_TIMEOUT,
}
ALLOWED = ALLOWED | frozenset(RECON)
# How long a command may take when its caller doesn't say. Anything not listed gets DEFAULT_TIMEOUT.
STORAGE_TIMEOUT = 10
TIMEOUTS: dict[tuple[str, ...], int] = {
    **RECON,
    UDISKS_OBJECTS_ARGV: STORAGE_TIMEOUT,
    FINDMNT_VERIFY_ARGV: STORAGE_TIMEOUT,
    DF_STORAGE_ARGV: STORAGE_TIMEOUT,
    JOURNAL_IO_ERRORS_ARGV: STORAGE_TIMEOUT,
}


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
        ("nft", "list", "ruleset"),
        ("ufw", "status", "verbose"),
    }
)
_PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,60}")
_ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}\$?")
_UDISKS_DRIVE = re.compile(r"/org/freedesktop/UDisks2/drives/[A-Za-z0-9_]{1,200}")
_UDISKS_SMART_IFACES = frozenset(
    {
        "org.freedesktop.UDisks2.NVMe.Controller",
        "org.freedesktop.UDisks2.Drive.Ata",
    }
)
_MOUNTPOINT = re.compile(r"/(?:[A-Za-z0-9._+@:,~= -]+(?:/[A-Za-z0-9._+@:,~= -]+)*)?")
# systemd.unit(5): prefix of ASCII letters, digits, ":", "-", "_", ".", "\", optional "@instance",
# and one of the eleven unit type suffixes, at most 255 characters in all. Leading "-" is only
# valid for the root units -.mount and -.slice, so an option flag can never pass as a unit name.
_UNIT_TYPES = "service|socket|device|mount|automount|swap|target|path|timer|slice|scope"
_UNIT_NAME = re.compile(
    rf"(?:[A-Za-z0-9_\\][A-Za-z0-9:_.@\\-]{{0,253}}\.(?:{_UNIT_TYPES})|-\.(?:mount|slice))"
)

_BOOT_ID = re.compile(r"[0-9a-f]{32}")
_UNIT_FOLDERS = frozenset(
    f"{root}/systemd/{scope}" for root in ("/usr/lib", "/lib") for scope in ("system", "user")
)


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
# dnf4 (RHEL 8 and 9, older Fedora) uses /var/cache/dnf, and words security another way.
DNF4_QUERIES: dict[str, tuple[str, ...]] = {
    **DNF_QUERIES,
    "security": ("updateinfo", "list", "--security"),
}
# Questions for pacman, zypper and apk. Each only reads what's already on disk: no refresh, no
# lock, no root. apk is told not to use the network, which it would otherwise do by itself.
PACKAGE_QUERIES: dict[tuple[str, str], tuple[str, ...]] = {
    ("pacman", "upgrades"): ("pacman", "-Qu"),
    ("pacman", "unneeded"): ("pacman", "-Qdtq"),
    ("pacman", "extras"): ("pacman", "-Qmq"),
    ("pacman", "check"): ("pacman", "-Dk"),
    ("zypper", "upgrades"): ("zypper", "--non-interactive", "--no-refresh", "list-updates"),
    ("zypper", "security"): (
        "zypper",
        "--non-interactive",
        "--no-refresh",
        "list-patches",
        "--category",
        "security",
    ),
    ("zypper", "unneeded"): (
        "zypper",
        "--non-interactive",
        "--no-refresh",
        "packages",
        "--unneeded",
    ),
    ("zypper", "extras"): ("zypper", "--non-interactive", "--no-refresh", "packages", "--orphaned"),
    ("zypper", "held"): ("zypper", "--non-interactive", "locks"),
    ("zypper", "check"): ("zypper", "--non-interactive", "--no-refresh", "verify", "--dry-run"),
    ("apk", "upgrades"): ("apk", "--no-network", "version", "-l", "<"),
}
_PACKAGE_TIMEOUT = 120


DNF4_CACHE = "/var/cache/dnf"
DNF5_CACHE = "/var/cache/libdnf5"


def run_dnf(query: str, v4: bool = False, cache: str = "") -> ProbeResult:
    """Ask dnf something from a fixed list.

    It would otherwise write to, and rotate, your ~/.local/state/dnf5.log each time. Its log goes to
    a private folder that's thrown away, so asking it leaves nothing changed. As a normal user it
    also has no cache of its own, so it's pointed at the system's, which it only reads.
    """
    queries = DNF4_QUERIES if v4 else DNF_QUERIES
    return _dnf(queries[query], _DNF_TIMEOUTS.get(query, DEFAULT_TIMEOUT), v4, cache)


def dnf_history(numbers: Sequence[int] = ()) -> ProbeResult:
    """dnf's list of what it did, or everything about the numbered ones. dnf 5 only."""
    if any(type(number) is not int or number < 1 for number in numbers):
        raise NotAllowed("dnf history info")
    wanted = ("info", *map(str, numbers)) if numbers else ("list",)
    return _dnf(("history", *wanted, "--json"), DEFAULT_TIMEOUT)


@contextmanager
def dnf_cache_view(system: Path = Path(DNF5_CACHE)) -> Iterator[str]:
    """A throwaway cache folder whose files are links to the system's, for dnf 5.

    Just after new data is downloaded, dnf wants to write an index beside it, which only root may.
    Here it writes its own. The system's files are only read, and nothing is downloaded.
    """
    # On disk rather than in /tmp, which is often memory. An index is around 15 MB.
    with tempfile.TemporaryDirectory(prefix="athena-dnf-", dir="/var/tmp") as view:
        for source in _inside(system):
            if not source.is_dir():
                continue
            copy = Path(view, source.name)
            copy.mkdir()
            for item in _inside(source):
                if item.name == "solv":
                    (copy / "solv").mkdir()
                    for index in _inside(item):
                        (copy / "solv" / index.name).symlink_to(index)
                else:
                    (copy / item.name).symlink_to(item)
        yield view


def _inside(folder: Path) -> list[Path]:
    try:
        return sorted(folder.iterdir())
    except OSError:
        return []


def _dnf(question: tuple[str, ...], timeout: int, v4: bool = False, cache: str = "") -> ProbeResult:
    shown = cache = cache or (DNF4_CACHE if v4 else DNF5_CACHE)
    if cache not in (DNF4_CACHE, DNF5_CACHE):
        shown = "(temporary)"
    with tempfile.TemporaryDirectory(prefix="athena-dnf-") as logs:
        argv = (
            "dnf",
            "-C",
            "-q",
            f"--setopt=cachedir={cache}",
            f"--setopt=logdir={logs}",
            *question,
        )
        result = _execute(argv, timeout)
    # The folder's name changes every time, and means nothing to anyone reading a report.
    clean = (*argv[:3], f"--setopt=cachedir={shown}", "--setopt=logdir=(temporary)", *argv[5:])
    return ProbeResult(clean, result.stdout, result.exit_code, result.failure, result.truncated)


def run_package(manager: str, query: str) -> ProbeResult:
    """Ask pacman, zypper or apk one question from PACKAGE_QUERIES. A KeyError is a bug."""
    argv = PACKAGE_QUERIES[(manager, query)]
    return _execute(argv, _PACKAGE_TIMEOUT)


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


def valid_mountpoint(path: str) -> bool:
    """An absolute mountpoint path with no traversal or control characters."""
    if not isinstance(path, str) or not path or len(path) > 256:
        return False
    if not _MOUNTPOINT.fullmatch(path):
        return False
    return not any(part in (".", "..") for part in path.split("/"))


def udisks_smart_attributes(drive_path: str, interface: str, timeout: int = 5) -> ProbeResult:
    """Read cached SMART attributes for one UDisks2 drive object over the system bus."""
    if not _UDISKS_DRIVE.fullmatch(drive_path) or interface not in _UDISKS_SMART_IFACES:
        raise NotAllowed(f"{interface} {drive_path}")
    return _execute(
        (
            "busctl",
            "--json=short",
            "call",
            "org.freedesktop.UDisks2",
            drive_path,
            interface,
            "SmartGetAttributes",
            "a{sv}",
            "0",
        ),
        timeout,
    )


def btrfs_usage(mountpoint: str, timeout: int = STORAGE_TIMEOUT) -> ProbeResult:
    """Read btrfs space usage for one mounted path. Unprivileged; per-device chunks need root."""
    if not valid_mountpoint(mountpoint):
        raise NotAllowed(f"btrfs filesystem usage {mountpoint}")
    return _execute(("btrfs", "filesystem", "usage", "-b", "--", mountpoint), timeout)


def btrfs_device_stats(mountpoint: str, timeout: int = STORAGE_TIMEOUT) -> ProbeResult:
    """Read btrfs device error counters for one mounted path."""
    if not valid_mountpoint(mountpoint):
        raise NotAllowed(f"btrfs device stats {mountpoint}")
    return _execute(("btrfs", "device", "stats", "--", mountpoint), timeout)


def valid_unit(name: str) -> bool:
    """A systemd unit name, checked against systemd.unit(5) so an option or path never passes."""
    return len(name) <= 255 and bool(_UNIT_NAME.fullmatch(name))


def read_unit_journal(name: str, *, user: bool = False, lines: int = 25) -> ProbeResult:
    """The last few journal lines of one checked systemd unit, as JSON."""
    if not valid_unit(name):
        return ProbeResult((), failure="invalid_unit")
    count = str(max(1, min(lines, 50)))
    scope = ("--user",) if user else ()
    command = (
        "journalctl",
        *scope,
        "-b",
        f"--unit={name}",
        "-n",
        count,
        "-o",
        "json",
        "--output-fields=PRIORITY,SYSLOG_IDENTIFIER,_COMM,MESSAGE,__REALTIME_TIMESTAMP",
        "--no-pager",
    )
    return _execute(command, 10)


def read_unit_properties(name: str, *, user: bool = False) -> ProbeResult:
    """Properties of one checked systemd unit, when a bulk read didn't include it."""
    if not valid_unit(name):
        return ProbeResult((), failure="invalid_unit")
    scope = ("--user",) if user else ()
    command = ("systemctl", *scope, "show", "--no-pager", "-p", UNIT_PROPERTIES, "--", name)
    return _execute(command, 10)


def boot_last_lines(boot_id: str) -> ProbeResult:
    """The last lines one start of this machine logged, to see whether it was shut down."""
    if not _BOOT_ID.fullmatch(boot_id):
        raise NotAllowed("journalctl -b")
    fields = "--output-fields=SYSLOG_IDENTIFIER,MESSAGE"
    return _execute(
        ("journalctl", "-b", boot_id, "-n", "40", "-o", "json", fields, "--no-pager"), 10
    )


def unit_file_owner(path: str) -> str:
    """The package a unit's file came from, or nothing if no package manager says."""
    folder, _, name = path.rpartition("/")
    if folder not in _UNIT_FOLDERS or not valid_unit(name):
        return ""
    for question in (
        ("rpm", "-qf", "--qf", "%{NAME}", "--", path),
        ("dpkg-query", "-S", "--", path),
        ("pacman", "-Qoq", "--", path),
    ):
        result = _execute(question, 10)
        if result.ok and result.stdout.strip():
            return result.stdout.split("\n")[0].partition(":")[0].partition(",")[0].strip()
    return ""


def run_as_root(argv: tuple[str, ...], timeout: int = DEFAULT_TIMEOUT) -> ProbeResult:
    """For `athena collect` only: a fixed list, plus the sudo rules of a checked account name."""
    named = len(argv) == 4 and argv[:3] == ("sudo", "-l", "-U") and _ACCOUNT.fullmatch(argv[3])
    if argv not in ROOT_ALLOWED and not named:
        raise NotAllowed(" ".join(argv))
    return _execute(argv, timeout)


# An agent's own shell cuts what a command prints at about this, so no more would have been read.
SHOWN_BYTES = 30_000
_read_so_far = 0
_counting = threading.Lock()


def bytes_read() -> int:
    """How much the programs run so far printed, as far as an agent would have seen it."""
    return _read_so_far


def _count(output: bytes) -> None:
    global _read_so_far
    with _counting:
        _read_so_far += min(len(output), SHOWN_BYTES)


# Where a real sudo is. Never looked up on PATH, where a program could put one of its own.
_SUDO = ("/usr/bin/sudo", "/run/wrappers/bin/sudo", "/usr/local/bin/sudo", "/bin/sudo")
NO_SUDO = "Athena asks for your sudo password to know a person agreed, and sudo isn't here."
NO_PASSWORD = (
    "Athena asks for your sudo password to know a person agreed, but sudo asks this account for "
    "none, so it can't tell."
)
NOT_AGREED = "sudo didn't accept a password, so nobody agreed."


def _sudo() -> str | None:
    for path in _SUDO:
        try:
            info = os.stat(path)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & stat.S_ISUID:
            return path
    return None


def system_program(name: str) -> str | None:
    """A program's path in the system's own folders, or None. Your own PATH isn't used."""
    return _sudo() if name == "sudo" else shutil.which(name, path=_SYSTEM_PATH)


def person_refused(question: str) -> str:
    """Ask for the sudo password, to know a person agreed. Empty if they did, or why not.

    An agent can type yes, or open a terminal to type it in, but it doesn't have the password. sudo
    reads it from the terminal itself, and Athena never sees it. A password typed earlier doesn't
    count, this one isn't remembered, and nothing is run as root.
    """
    sudo = _sudo()
    if sudo is None:
        return NO_SUDO
    env = {**os.environ, "LC_ALL": "C"}
    quiet = subprocess.DEVNULL
    try:
        free = subprocess.run(
            (sudo, "-k", "-n", "-v"), stdin=quiet, stdout=quiet, stderr=quiet, env=env, timeout=20
        )
        if free.returncode == 0:
            return NO_PASSWORD
        prompt = question.replace("%", "%%")
        asked = subprocess.run((sudo, "-k", "-v", "-p", prompt), env=env)
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        return NOT_AGREED
    return "" if asked.returncode == 0 else NOT_AGREED


def _execute(argv: tuple[str, ...], timeout: int) -> ProbeResult:
    env = {**os.environ, **_ENVIRONMENT}
    env["PATH"] = _search_path(os.environ.get("PATH", ""))
    if shutil.which(argv[0], path=env["PATH"]) is None:
        return ProbeResult(argv, failure="missing_program")
    cap = OUTPUT_CAPS.get(argv, MAX_OUTPUT_BYTES)
    try:
        child = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    except OSError:
        return ProbeResult(argv, failure="failed")
    try:
        output, errors, truncated = _drain(child, cap, time.monotonic() + timeout)
        if truncated:
            _stop(child)
    except subprocess.TimeoutExpired:
        return ProbeResult(argv, failure="timeout")
    except OSError:
        return ProbeResult(argv, failure="failed")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        child.stdout.close()
        child.stderr.close()
    _count(output)
    text = output[:cap].decode("utf-8", "replace")
    if truncated:
        # It was stopped for saying too much, so its exit code says nothing.
        return ProbeResult(argv, text, None, "", True)
    failure = ""
    if child.returncode != 0:
        if _PERMISSION.search(errors):
            failure = "permission_denied"
        elif _UNAVAILABLE.search(errors):
            failure = "service_unavailable"
        else:
            failure = "failed"
    return ProbeResult(argv, text, child.returncode, failure)


def _drain(child: subprocess.Popen, cap: int, deadline: float) -> tuple[bytes, bytes, bool]:
    """Read both pipes as they fill, keeping no more than `cap` of stdout and a little of stderr.

    Stops as soon as stdout is over the cap. Raises TimeoutExpired at the deadline.
    """
    output, errors = bytearray(), bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ, output)
        selector.register(child.stderr, selectors.EVENT_READ, errors)
        while selector.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(child.args, 0)
            for key, _events in selector.select(left):
                chunk = os.read(key.fd, _CHUNK)
                if not chunk:
                    selector.unregister(key.fileobj)
                elif key.data is errors:
                    errors += chunk[: _STDERR_KEPT - len(errors)]
                else:
                    output += chunk[: cap + 1 - len(output)]
                    if len(output) > cap:
                        return bytes(output), bytes(errors), True
    child.wait(max(0.0, deadline - time.monotonic()))
    return bytes(output), bytes(errors), False


def _stop(child: subprocess.Popen) -> None:
    child.terminate()
    try:
        child.wait(1)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
