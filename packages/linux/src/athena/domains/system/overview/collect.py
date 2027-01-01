"""Read the machine into a snapshot. This is the only part of the overview that touches it."""

import base64
import hashlib
import json
import os
import re
import shutil
import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from athena.core import settings
from athena.domains.system import host as system_host
from athena.domains.system import packages as package_checks
from athena.safety import probe

SNAPSHOT_SCHEMA = "athena.overview-snapshot/0"
ROOT_SCHEMA = "athena.collected/0"
MAX_FILE_BYTES = 256 * 1024
_KEY_TYPE = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk)-[a-z0-9@.-]+)\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$")
BACKUP_TOOLS = ("snapper", "timeshift", "restic", "borg", "duplicity", "rsnapshot")
COMMANDS = {
    "ssh_active": ("systemctl", "is-active", "sshd"),
    "ssh_enabled": ("systemctl", "is-enabled", "sshd"),
    "bt_service": ("systemctl", "is-active", "bluetooth"),
    "failed_system": ("systemctl", "--failed", "--output=json", "--no-pager"),
    "failed_user": ("systemctl", "--user", "--failed", "--output=json", "--no-pager"),
    "listening": ("ss", "-H", "-tuln"),
    # Listeners only, with the systemd unit of each, so open ports can be named without root.
    "listening_owners": ("ss", "-H", "-tulne"),
    "firewall_state": ("firewall-cmd", "--state"),
    "firewall_services": ("firewall-cmd", "--list-services"),
    "ufw": ("ufw", "status"),
    "passwd": ("getent", "passwd"),
    "group": ("getent", "group"),
    "sudo_self": ("sudo", "-n", "-l"),
    "who": ("who",),
    "connections": (
        "nmcli",
        "-t",
        "-f",
        "NAME,TYPE,DEVICE,STATE",
        "connection",
        "show",
        "--active",
    ),
    "wifi": ("nmcli", "-t", "-f", "IN-USE,SECURITY", "device", "wifi", "list", "--rescan", "no"),
    "routes": ("ip", "-j", "route", "show", "default"),
    "dns": ("resolvectl", "dns"),
    "bluetooth": (
        "busctl",
        "--json=short",
        "call",
        "org.bluez",
        "/",
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
    ),
    "rfkill": ("rfkill", "-J"),
    "selinux": ("getenforce",),
    "apparmor": ("aa-enabled",),
    "secure_boot": ("mokutil", "--sb-state"),
    "disks": ("lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINTS"),
    "df": ("df", "--output=target,pcent", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs"),
    "ntp": ("timedatectl", "show", "-p", "NTPSynchronized"),
    "kernel": ("uname", "-r"),
    "kernels": ("rpm", "-q", "--last", "kernel"),
    "power": ("powerprofilesctl", "get"),
    "memory_by_program": ("ps", "-eo", "rss=,comm=", "--sort=-rss"),
    "oom": ("journalctl", "-k", "-b", "-o", "cat", "--no-pager", "-g", "Out of memory|oom-kill"),
    "log_ssh": (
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
    "log_sudo": (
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
    "firewall_log": ("firewall-cmd", "--get-log-denied"),
    "journal_size": ("journalctl", "--disk-usage"),
    "fstrim": ("systemctl", "is-enabled", "fstrim.timer"),
    "disk_kinds": ("lsblk", "-dno", "NAME,ROTA,TYPE"),
    "log_firewall": (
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
# Newer than some saved snapshots, so a snapshot without them is still accepted.
OPTIONAL_COMMANDS = {
    "ssh_deb_active": ("systemctl", "is-active", "ssh"),
    "ssh_deb_enabled": ("systemctl", "is-enabled", "ssh"),
    "ssh_socket_active": ("systemctl", "is-active", "ssh.socket"),
    "ssh_socket_enabled": ("systemctl", "is-enabled", "ssh.socket"),
    "log_ssh_deb": (
        "journalctl",
        "-u",
        "ssh",
        "--since",
        "-7d",
        "-o",
        "cat",
        "--no-pager",
        "-g",
        "Failed |Invalid user|Accepted ",
    ),
    "nft_ruleset": ("nft", "list", "ruleset"),
    "dpkg_kernels": (
        "dpkg-query",
        "--show",
        "--showformat=${db:Status-Abbrev}\t${Package}\t${Version}\n",
        "linux-image-[0-9]*",
    ),
    "ip_addrs": ("ip", "-j", "addr", "show"),
}
CPUINFO_BYTES = 64 * 1024
# Some can wait on a daemon that isn't there. A slow one shouldn't hold up the rest.
_TIMEOUTS = {"bluetooth": 5, "wifi": 5, "firewall_services": 5}
PROC_FILES = {
    "meminfo": "/proc/meminfo",
    "loadavg": "/proc/loadavg",
    "uptime": "/proc/uptime",
    "pressure_cpu": "/proc/pressure/cpu",
    "pressure_memory": "/proc/pressure/memory",
    "pressure_io": "/proc/pressure/io",
    "nsswitch": "/etc/nsswitch.conf",
}


def read_keys(file: Path) -> list[dict] | None:
    """What can log in with a public key file. None if there's no file.

    Only what identifies each key is kept: never the key itself, though it's a public one.
    """
    try:
        descriptor = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(descriptor, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            return None
        text = source.read(MAX_FILE_BYTES).decode("utf-8", "replace")
    keys = []
    for line in text.splitlines():
        line = line.strip()
        match = _KEY_TYPE.search(line) if line and not line.startswith("#") else None
        if match:
            keys.append(
                {
                    "type": match[1],
                    "fingerprint": _fingerprint(match[2]),
                    "comment": (match[3] or "").strip()[:200],
                    "options": line[: match.start(1)].strip()[:300],
                }
            )
    return keys


def _fingerprint(blob: str) -> str:
    try:
        digest = hashlib.sha256(base64.b64decode(blob, validate=True)).digest()
    except ValueError:
        return "unreadable"
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _read_small(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")[:MAX_FILE_BYTES]
    except OSError:
        return ""


def _read_head(path: str, limit: int) -> str:
    try:
        with open(path, "rb") as source:
            return source.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _wireless_ifaces(root: Path = Path("/sys/class/net")) -> str | None:
    """Names of the Wi-Fi interfaces, one a line. None if sysfs can't be listed."""
    try:
        return "\n".join(sorted(p.name for p in root.iterdir() if (p / "wireless").is_dir()))
    except OSError:
        return None


def _rfkill_sysfs(root: Path = Path("/sys/class/rfkill")) -> str | None:
    """The radios and whether each is blocked, as JSON. None if the kernel doesn't list them."""
    try:
        folders = sorted(root.glob("rfkill*")) if root.is_dir() else None
    except OSError:
        return None
    if folders is None:
        return None
    radios = [
        {key: _read_small(str(folder / key)).strip() for key in ("name", "type", "soft", "hard")}
        for folder in folders
    ]
    return json.dumps(radios)


def _system_files() -> dict[str, str]:
    files = {name: _read_small(path) for name, path in PROC_FILES.items()}
    files["cpuinfo"] = _read_head("/proc/cpuinfo", CPUINFO_BYTES)
    files["apparmor_sysfs"] = _read_small("/sys/module/apparmor/parameters/enabled")
    # Left out when they can't be read, so "none there" and "couldn't look" stay different.
    for name, value in (("wireless_ifaces", _wireless_ifaces()), ("rfkill_sysfs", _rfkill_sysfs())):
        if value is not None:
            files[name] = value
    return files


def trusted_file() -> Path:
    return settings.config_dir() / "trusted-networks.json"


def trusted_networks() -> list[str]:
    """Networks you've said you trust. Only you add to this, and nothing else is remembered."""
    try:
        names = json.loads(trusted_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [name for name in names if isinstance(name, str)] if isinstance(names, list) else []


def set_trusted(names: list[str]) -> None:
    file = trusted_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    temporary = file.with_name(f".{file.name}.tmp")
    temporary.write_text(json.dumps(sorted(set(names)), indent=1), encoding="utf-8")
    os.replace(temporary, file)


def collected_file(home: Path | None = None) -> Path:
    if home is not None:
        return home / ".local" / "share" / "athena" / "collected" / "root.json"
    return settings.data_dir() / "collected" / "root.json"


def read_collected() -> dict | None:
    """What `athena collect` saved, if it's yours, private, and looks right."""
    file = collected_file()
    try:
        info = file.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return None
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("schema") == ROOT_SCHEMA else None


def collect() -> dict:
    """Read everything once. Slow commands run side by side, and none of them change anything."""
    host = system_host.describe()
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {
            name: pool.submit(probe.run, argv, _TIMEOUTS.get(name, probe.DEFAULT_TIMEOUT))
            for name, argv in (COMMANDS | OPTIONAL_COMMANDS).items()
        }
        # The package manager is the slowest, so it shouldn't wait for the rest to finish first.
        packages = pool.submit(package_checks.collect_sources, package_checks.FAST, host)
    sources = {}
    for name, future in futures.items():
        result = future.result()
        sources[name] = {
            "argv": list(result.argv),
            "exit_code": result.exit_code,
            "failure": result.failure,
            "stdout": result.stdout,
            "truncated": result.truncated,
        }
    home = Path.home()
    keys = read_keys(home / ".ssh" / "authorized_keys")
    return {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "overview",
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": host,
        "user": _user_name(sources),
        "sources": sources,
        "packages": {
            "cache_updated": package_checks.cache_updated(host),
            "sources": packages.result(),
        },
        "files": _system_files(),
        "authorized_keys": keys,
        "screen_lock": _read_small(str(home / ".config" / "kscreenlockerrc")),
        "backup_tools": [tool for tool in BACKUP_TOOLS if shutil.which(tool)],
        "trusted_networks": trusted_networks(),
        "root": read_collected(),
    }


def _user_name(sources: dict) -> str:
    uid = str(os.getuid())
    for line in sources["passwd"]["stdout"].splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[2] == uid:
            return fields[0]
    return ""


class BadSnapshot(Exception):
    """A saved snapshot can't be used."""


def check_snapshot(data: object) -> dict:
    """A snapshot from a file could hold anything, so its shape is checked first."""
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot("This isn't an Athena overview snapshot.")
    sources = data.get("sources")
    if not isinstance(sources, dict) or not isinstance(data.get("files"), dict):
        raise BadSnapshot("This snapshot is missing its data.")
    for name in COMMANDS:
        source = sources.get(name)
        if not isinstance(source, dict) or not isinstance(source.get("stdout"), str):
            raise BadSnapshot(f"This snapshot is missing {name}.")
    for name in OPTIONAL_COMMANDS:
        source = sources.get(name)
        if source is not None and not (
            isinstance(source, dict) and isinstance(source.get("stdout"), str)
        ):
            raise BadSnapshot(f"This snapshot has unreadable data for {name}.")
    if not all(isinstance(text, str) for text in data["files"].values()):
        raise BadSnapshot("This snapshot has unreadable files.")
    if not isinstance(data.get("host"), dict):
        raise BadSnapshot("This snapshot doesn't say which system it's from.")
    return data
