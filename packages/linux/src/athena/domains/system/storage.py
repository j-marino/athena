"""Disk health, filesystem space, mounts, RAID, btrfs, TRIM and swap without root.

collect() reads the system through safety.probe and direct /proc and /sys reads, and drops disk
serials, WWNs and full device identifiers before building the snapshot. report() is a pure function
of that snapshot: identical snapshots always yield identical bytes, with no clock read.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from athena import contract
from athena.contract import Action, Check, Evidence, Finding, Report
from athena.core.redact import redact_secrets
from athena.core.sanitize import agent_clean
from athena.domains.system import host as system_host
from athena.safety import probe

SNAPSHOT_SCHEMA = "athena.snapshot/0"
DOMAIN = "system"

# Commands already on probe.ALLOWED (kept as constants so tests and callers share them).
GROUPS_COMMAND = ("getent", "group")
JOURNAL_SIZE_COMMAND = ("journalctl", "--disk-usage")
FSTRIM_COMMAND = ("systemctl", "is-enabled", "fstrim.timer")
DISK_KINDS_COMMAND = ("lsblk", "-dno", "NAME,ROTA,TYPE")

LOG_GROUPS = {"wheel", "adm", "systemd-journal"}
MAX_FILE_BYTES = 256 * 1024

# Thresholds grounded in primary sources:
# - Space & inodes: ext4 reserves 5% for root by default (mke2fs(8) `-m 5`); 85% marks tightening
#   headroom (triggers measuring big places), 90%/97% match Athena overview health.disk_full.
SPACE_FILLING_PCT = 85
SPACE_WARN_PCT = 90
SPACE_CRIT_PCT = 97
INODE_LOW_PCT = 85
INODE_WARN_PCT = 90
INODE_CRIT_PCT = 97

# - btrfs: btrfs-filesystem(8) & kernel ENOSPC guidance — when unallocated space drops below ~1 GiB
#   (or metadata approaches full with little unallocated headroom), btrfs can fail with ENOSPC even
#   when statfs/df still reports free data space.
BTRFS_LOW_UNALLOC_BYTES = 1024**3
BTRFS_TIGHT_UNALLOC_BYTES = 2 * 1024**3
BTRFS_ALLOC_HIGH_RATIO = 0.90
BTRFS_META_HIGH_RATIO = 0.90

# - Big places: only report places >= 100 MiB (or unreadable/partial ones) when a filesystem fills.
BIG_PLACE_MIN_BYTES = 100 * 1024 * 1024
BIG_PLACE_PER_BUDGET_S = 1.5
BIG_PLACE_TOTAL_BUDGET_S = 4.0
MAX_BIG_PLACES = 6

# - NVMe & ATA SMART thresholds:
#   * NVMe spec (NVM Express Base Spec, SMART / Health Info Log 02h):
#     - Percentage Used >= 100% is rated endurance; 80%/90%/100% warn progressively.
#     - Available Spare <= Spare Threshold triggers spare warning; +10pp gives early notice.
#     - WCTEMP / CCTEMP from Identify Controller define the drive's own warning/critical temps.
#   * Fallback temperatures when drive thresholds aren't reported:
#     - Spinning HDD: 55 C warn / 60 C critical (typical desktop HDD ceiling, Seagate/WD specs).
#     - SSD / NVMe: 70 C warn / 80 C critical (typical consumer NVMe/SSD operating ceiling).
#   * ATA bad sectors (ID 5 reallocated, ID 197 pending, ID 198 uncorrectable): any > 0 is risky
#     (Pinheiro et al., Google 2007 "Failure Trends in a Large Disk Drive Population").
NVME_WEAR_LOW = 80
NVME_WEAR_WARN = 90
NVME_WEAR_CRIT = 100
NVME_SPARE_MARGIN = 10
HDD_TEMP_WARN_C = 55.0
HDD_TEMP_CRIT_C = 60.0
SSD_TEMP_WARN_C = 70.0
SSD_TEMP_CRIT_C = 80.0
SMART_STALE_SECONDS = 7 * 86400

# - Swap: warn when swap is >= 85% full; high if >= 95% full while available RAM < 10%.
SWAP_WARN_RATIO = 0.85
SWAP_CRIT_RATIO = 0.95
LOW_RAM_FOR_NO_SWAP_KIB = 8 * 1024 * 1024  # 8 GiB

# Pseudo, virtual, or naturally read-only image filesystems excluded from real-filesystem checks.
VIRTUAL_FSTYPES = frozenset(
    {
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "cramfs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "erofs",
        "fuse.gvfsd-fuse",
        "fuse.lxcfs",
        "fuse.portal",
        "fuse.snapfuse",
        "fusectl",
        "hugetlbfs",
        "iso9660",
        "mqueue",
        "nsfs",
        "overlay",
        "proc",
        "pstore",
        "ramfs",
        "romfs",
        "rpc_pipefs",
        "securityfs",
        "selinuxfs",
        "squashfs",
        "sysfs",
        "tmpfs",
        "tracefs",
        "udf",
    }
)
WRITABLE_FSTYPES = frozenset(
    {
        "bcachefs",
        "btrfs",
        "exfat",
        "ext2",
        "ext3",
        "ext4",
        "f2fs",
        "jfs",
        "ntfs",
        "ntfs3",
        "reiserfs",
        "vfat",
        "xfs",
        "zfs",
    }
)

_SIZE_RE = re.compile(r"take up ([0-9.]+)\s*([KMGT]?)i?B?\b")
_POWERS = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
_OCTAL_ESCAPE = re.compile(r"\\([0-7]{3})")
_SCRUB_DEVID = re.compile(
    r"(?:/dev/disk/by-(?:id|wwn|path|uuid|partuuid)/[^\s,;:)\]]+"
    r"|/org/freedesktop/UDisks2/drives/[^\s,;:)\]]+)"
)
_SAFE_CLEANUP_PATH = re.compile(r"/(?:[A-Za-z0-9._+@:,~=-]+(?:/[A-Za-z0-9._+@:,~=-]+)*)")
_BTRFS_KV = re.compile(r"^\s*([^:]+):\s*(\d+)(?:\s*\(min:\s*(\d+)\)|\s*\(used:\s*(\d+)\))?")
_BTRFS_GROUP = re.compile(r"^(Data|Metadata|System),([^:]+):\s*Size:(\d+),\s*Used:(\d+)", re.M)
_BTRFS_STAT = re.compile(r"^\s*\[[^\]]+\]\.(\w+)\s+(\d+)\s*$", re.M)
_MD_HEADER = re.compile(r"^(md\d+)\s*:\s*(\S+)\s+(.*)$")
_MD_STATUS = re.compile(r"\[(\d+)/(\d+)\]\s+\[([U_]+)\]")
_MD_PROGRESS = re.compile(r"(recovery|resync|reshape|check)\s*=\s*([0-9.]+%)")
_FINDMNT_ISSUE = re.compile(r"^\s*\[([EW])\]\s+(.+)$")


def _one_line(text: str, limit: int = 200) -> str:
    return " ".join(agent_clean(text, limit).split())


def _scrub(text: str, limit: int = 240) -> str:
    """Clean untrusted text, hide secrets, and strip serial-bearing device paths."""
    cleaned = _SCRUB_DEVID.sub("<device>", redact_secrets(text[:2000]))
    return _one_line(cleaned, limit)


def _fmt_bytes(num: int | float) -> str:
    value = float(max(0, num))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TiB"


def _unescape_mount(path: str) -> str:
    return _OCTAL_ESCAPE.sub(lambda m: chr(int(m[1], 8)), path)


def _read_small(path: Path | str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")[:MAX_FILE_BYTES]
    except OSError:
        return None


def _source_dict(result: probe.ProbeResult, *, include_stdout: bool = True) -> dict:
    data = {
        "argv": list(result.argv),
        "exit_code": result.exit_code,
        "failure": result.failure,
        "truncated": result.truncated,
    }
    if include_stdout:
        data["stdout"] = result.stdout
    return data


def _log_reader() -> bool:
    """Whether this account can read the whole system's kernel journal."""
    if os.geteuid() == 0:
        return True
    mine = {os.getegid(), *os.getgroups()}
    result = probe.run(GROUPS_COMMAND)
    for line in result.stdout.splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[0] in LOG_GROUPS and fields[2].isdigit():
            if int(fields[2]) in mine:
                return True
    return False


# ---- Shared SSD TRIM check (reused by overview/rules.py and storage.py)


def check_trim(
    disk_kinds_stdout: str,
    fstrim_stdout: str,
    *,
    check_id: str = "sys.storage.trim",
    rule_id: str = "sys.storage.trim_off",
    disk_kinds_failure: str = "",
    fstrim_failure: str = "",
) -> tuple[list[Finding], Check]:
    """Check whether weekly SSD trimming (fstrim.timer) is enabled when an SSD is present."""
    if disk_kinds_failure == "missing_program" or fstrim_failure == "missing_program":
        return [], Check(check_id, "unsupported", "missing_program")
    solid = [
        fields[0]
        for fields in map(str.split, disk_kinds_stdout.splitlines())
        if len(fields) == 3 and fields[1] == "0" and fields[2] == "disk" and "zram" not in fields[0]
    ]
    state = fstrim_stdout.strip()
    if solid and state in ("enabled", "enabled-runtime", "static", "disabled", "masked"):
        check = Check(check_id, "ran")
        if state in ("disabled", "masked"):
            extra = (
                " It is currently masked, so unmask it first with "
                "`sudo systemctl unmask fstrim.timer`."
                if state == "masked"
                else ""
            )
            return [
                Finding(
                    rule_id,
                    "fstrim",
                    DOMAIN,
                    "low",
                    "certain",
                    "Read from lsblk and systemd.",
                    "Weekly SSD trimming is off",
                    "Trimming tells an SSD which space is free, which keeps it fast. It's safe, "
                    "and usually on by default." + extra,
                    (),
                    (
                        Action(
                            "enable",
                            "To turn it on",
                            ("sudo", "systemctl", "enable", "--now", "fstrim.timer"),
                            "system_change",
                            needs_root=True,
                            undo=("sudo", "systemctl", "disable", "--now", "fstrim.timer"),
                        ),
                    ),
                )
            ], check
        return [], check
    return [], Check(check_id, "unsupported", "no_ssd_or_unknown")


# ---- Pure parsers


def parse_mountinfo(text: str) -> list[dict]:
    """Parse /proc/self/mountinfo lines per proc_pid_mountinfo(5)."""
    mounts = []
    for line in text.splitlines():
        before, sep, after = line.partition(" - ")
        if not sep:
            continue
        left = before.split(" ")
        right = after.split(" ", 2)
        if len(left) < 6 or len(right) < 3:
            continue
        mounts.append(
            {
                "dev_id": left[2],
                "root": _unescape_mount(left[3]),
                "mountpoint": _unescape_mount(left[4]),
                "mount_opts": set(left[5].split(",")),
                "fstype": right[0],
                "source": _unescape_mount(right[1]),
                "super_opts": set(right[2].split(",")),
            }
        )
    return mounts


def parse_fstab(text: str) -> dict[str, set[str]]:
    """Map each mountpoint in /etc/fstab to its configured mount options."""
    entries: dict[str, set[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) >= 4:
            entries[_unescape_mount(fields[1])] = set(fields[3].split(","))
    return entries


def parse_df(text: str) -> list[dict]:
    """Parse df -B1 -l --output=fstype,size,used,avail,pcent,itotal,iused,iavail,ipcent,target."""
    rows = []
    lines = text.splitlines()
    if len(lines) < 2:
        return rows
    for line in lines[1:]:
        parts = line.split(None, 9)
        if len(parts) < 10:
            continue
        fstype, size, used, avail, pcent, itotal, iused, iavail, ipcent, target = parts
        if fstype in VIRTUAL_FSTYPES:
            continue
        if not (size.isdigit() and used.isdigit() and avail.isdigit()):
            continue
        use_pct = int(pcent[:-1]) if pcent.endswith("%") and pcent[:-1].isdigit() else None
        i_total = int(itotal) if itotal.isdigit() else 0
        i_used = int(iused) if iused.isdigit() else 0
        i_avail = int(iavail) if iavail.isdigit() else 0
        i_pct = int(ipcent[:-1]) if ipcent.endswith("%") and ipcent[:-1].isdigit() else None
        rows.append(
            {
                "fstype": fstype,
                "size": int(size),
                "used": int(used),
                "avail": int(avail),
                "use_pct": use_pct,
                "itotal": i_total,
                "iused": i_used,
                "iavail": i_avail,
                "inode_pct": i_pct,
                "target": target.strip(),
            }
        )
    return rows


def parse_btrfs_usage(text: str) -> dict | None:
    """Parse `btrfs filesystem usage -b` output."""
    if "Overall:" not in text:
        return None
    overall: dict[str, int] = {}
    for line in text.splitlines():
        match = _BTRFS_KV.match(line)
        if not match:
            continue
        key = match[1].strip()
        val = int(match[2])
        if key == "Device size":
            overall["device_size"] = val
        elif key == "Device allocated":
            overall["device_allocated"] = val
        elif key == "Device unallocated":
            overall["device_unallocated"] = val
        elif key == "Device missing":
            overall["device_missing"] = val
        elif key == "Used":
            overall["used"] = val
        elif key == "Free (estimated)":
            overall["free_estimated"] = val
            if match[3]:
                overall["free_min"] = int(match[3])
        elif key == "Global reserve":
            overall["global_reserve"] = val
            if match[4]:
                overall["global_reserve_used"] = int(match[4])
    groups = {}
    for kind, profile, size, used in _BTRFS_GROUP.findall(text):
        groups[kind.lower()] = {"profile": profile.strip(), "size": int(size), "used": int(used)}
    if "device_size" not in overall:
        return None
    # Root runs include a trailing per-device `Unallocated:` section; unprivileged runs omit it.
    has_per_device = "\nUnallocated:\n" in text
    return {"overall": overall, "groups": groups, "needs_root_detail": not has_per_device}


def parse_btrfs_device_stats(text: str) -> dict[str, int]:
    """Sum btrfs device error counters across all devices of one filesystem."""
    totals: dict[str, int] = {}
    for key, val in _BTRFS_STAT.findall(text):
        totals[key] = totals.get(key, 0) + int(val)
    return totals


def parse_journal_size(text: str) -> int | None:
    match = _SIZE_RE.search(text)
    if not match:
        return None
    return int(float(match[1]) * _POWERS[match[2]])


def parse_mdstat(text: str) -> list[dict]:
    """Parse /proc/mdstat per Linux kernel Documentation/admin-guide/md.rst."""
    arrays: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        if not line.strip() or line.startswith(("Personalities", "unused devices")):
            continue
        header = _MD_HEADER.match(line)
        if header:
            name, state, rest = header[1], header[2], header[3]
            tokens = rest.split()
            level = (
                tokens[0]
                if tokens and tokens[0].startswith(("raid", "linear", "multipath"))
                else ""
            )
            failed_members = sum(1 for tok in tokens if "(F)" in tok)
            current = {
                "name": name,
                "state": state,
                "level": level,
                "failed_members": failed_members,
                "expected": None,
                "active": None,
                "slots": "",
                "progress": "",
            }
            arrays.append(current)
            continue
        if current is None:
            continue
        status = _MD_STATUS.search(line)
        if status:
            current["expected"] = int(status[1])
            current["active"] = int(status[2])
            current["slots"] = status[3]
        progress = _MD_PROGRESS.search(line)
        if progress:
            current["progress"] = f"{progress[1]} {progress[2]}"
    return arrays


def parse_swaps(text: str) -> list[dict]:
    """Parse /proc/swaps. Sizes are in KiB."""
    rows = []
    lines = text.splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 5 or not (parts[2].isdigit() and parts[3].isdigit()):
            continue
        raw_name = parts[0]
        kind = parts[1]
        if raw_name.startswith("/dev/zram"):
            label = Path(raw_name).name
        elif kind == "file":
            label = "swap file"
        else:
            label = "swap partition"
        rows.append(
            {
                "label": label,
                "type": kind,
                "size_kib": int(parts[2]),
                "used_kib": int(parts[3]),
                "priority": int(parts[4]) if parts[4].lstrip("-").isdigit() else 0,
            }
        )
    return rows


def parse_zram_mm_stat(text: str) -> dict[str, int] | None:
    """Parse /sys/block/zram*/mm_stat per kernel Documentation/admin-guide/blockdev/zram.rst."""
    parts = text.split()
    if len(parts) < 3 or not all(p.isdigit() for p in parts[:3]):
        return None
    return {
        "orig_data_size": int(parts[0]),
        "compr_data_size": int(parts[1]),
        "mem_used_total": int(parts[2]),
    }


def _kib(meminfo: str, name: str) -> int:
    match = re.search(rf"^{name}:\s+(\d+) kB", meminfo, re.M)
    return int(match[1]) if match else 0


def parse_findmnt_verify(text: str) -> list[dict]:
    """Parse `findmnt --verify` stdout into structured errors and warnings."""
    issues = []
    target = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Success,"):
            continue
        match = _FINDMNT_ISSUE.match(line)
        if match:
            issues.append({"level": match[1], "target": target, "message": match[2].strip()})
        elif "parse error" in stripped.lower():
            issues.append({"level": "E", "target": target or "/etc/fstab", "message": stripped})
        elif not line[0].isspace():
            target = stripped
    return issues


def _prop(iface: dict, key: str, default=None):
    entry = iface.get(key)
    return entry.get("data", default) if isinstance(entry, dict) else default


def parse_udisks_objects(
    stdout: str,
) -> tuple[list[dict], list[tuple[int, str, str]]] | None:
    """Extract sanitized drives from UDisks2 GetManagedObjects JSON.

    Never retains Serial, WWN, Id, SiblingId, NQN, or D-Bus object paths in the drive dicts.
    Returns (drives, smart_attr_queries) where smart_attr_queries is [(idx, drive_path, iface)],
    or None if stdout is not valid UDisks2 JSON.
    """
    try:
        parsed = json.loads(stdout)
        objects = parsed["data"][0]
    except (ValueError, TypeError, KeyError, IndexError):
        return None
    if not isinstance(objects, dict):
        return None
    drives: list[dict] = []
    queries: list[tuple[int, str, str]] = []
    for path, ifaces in sorted(objects.items()):
        if not isinstance(path, str) or not isinstance(ifaces, dict):
            continue
        drive = ifaces.get("org.freedesktop.UDisks2.Drive")
        if not isinstance(drive, dict):
            continue
        nvme = ifaces.get("org.freedesktop.UDisks2.NVMe.Controller")
        ata = ifaces.get("org.freedesktop.UDisks2.Drive.Ata")
        has_nvme = isinstance(nvme, dict)
        has_ata = isinstance(ata, dict)
        # Skip empty removable card readers and optical drives without SMART interfaces.
        if not has_nvme and not has_ata:
            if _prop(drive, "Optical", False):
                continue
            if _prop(drive, "MediaAvailable", True) is False and _prop(drive, "Size", 0) == 0:
                continue
        model = _one_line(str(_prop(drive, "Model", "") or ""), 100)
        vendor = _one_line(str(_prop(drive, "Vendor", "") or ""), 60)
        rotation = _prop(drive, "RotationRate", -1)
        size_bytes = _prop(drive, "Size", 0)
        removable = bool(_prop(drive, "Removable", False))
        entry: dict = {
            "model": model,
            "vendor": vendor,
            "kind": "nvme" if has_nvme else ("ata" if has_ata else "other"),
            "rotation_rate": int(rotation) if isinstance(rotation, int) else -1,
            "size_bytes": int(size_bytes) if isinstance(size_bytes, int) else 0,
            "removable": removable,
            "smart_supported": None,
            "smart_enabled": None,
            "smart_updated": 0,
            "smart_failing": None,
            "smart_num_attrs_failing": None,
            "smart_bad_sectors": None,
            "smart_selftest_status": "",
            "temperature_k": None,
            "nvme_critical_warnings": [],
            "nvme_avail_spare": None,
            "nvme_spare_thresh": None,
            "nvme_percent_used": None,
            "nvme_media_errors": None,
            "nvme_wctemp_k": None,
            "nvme_cctemp_k": None,
            "ata_reallocated": None,
            "ata_pending": None,
            "ata_uncorrectable": None,
            "attrs_status": "unsupported",
        }
        if has_nvme:
            entry["smart_supported"] = True
            entry["smart_enabled"] = True
            updated = _prop(nvme, "SmartUpdated", 0)
            entry["smart_updated"] = int(updated) if isinstance(updated, int) and updated > 0 else 0
            temp = _prop(nvme, "SmartTemperature", 0)
            if isinstance(temp, int | float) and temp > 0:
                entry["temperature_k"] = float(temp)
            warnings = _prop(nvme, "SmartCriticalWarning", [])
            if isinstance(warnings, list):
                entry["nvme_critical_warnings"] = [
                    _one_line(str(w), 40) for w in warnings if isinstance(w, str) and w.strip()
                ]
            selftest = _prop(nvme, "SmartSelftestStatus", "")
            if isinstance(selftest, str):
                entry["smart_selftest_status"] = _one_line(selftest, 40)
            entry["attrs_status"] = "skipped"
            queries.append((len(drives), path, "org.freedesktop.UDisks2.NVMe.Controller"))
        elif has_ata:
            supported = bool(_prop(ata, "SmartSupported", False))
            enabled = bool(_prop(ata, "SmartEnabled", False))
            entry["smart_supported"] = supported
            entry["smart_enabled"] = enabled
            updated = _prop(ata, "SmartUpdated", 0)
            entry["smart_updated"] = int(updated) if isinstance(updated, int) and updated > 0 else 0
            if supported and enabled and entry["smart_updated"] > 0:
                failing = _prop(ata, "SmartFailing")
                if isinstance(failing, bool):
                    entry["smart_failing"] = failing
                n_fail = _prop(ata, "SmartNumAttributesFailing", -1)
                if isinstance(n_fail, int) and n_fail >= 0:
                    entry["smart_num_attrs_failing"] = n_fail
                bad = _prop(ata, "SmartNumBadSectors", -1)
                if isinstance(bad, int) and bad >= 0:
                    entry["smart_bad_sectors"] = bad
                temp = _prop(ata, "SmartTemperature", 0.0)
                if isinstance(temp, int | float) and temp > 0:
                    entry["temperature_k"] = float(temp)
                selftest = _prop(ata, "SmartSelftestStatus", "")
                if isinstance(selftest, str):
                    entry["smart_selftest_status"] = _one_line(selftest, 40)
                entry["attrs_status"] = "skipped"
                queries.append((len(drives), path, "org.freedesktop.UDisks2.Drive.Ata"))
        drives.append(entry)
    return drives, queries


def parse_nvme_attributes(stdout: str) -> dict | None:
    """Parse org.freedesktop.UDisks2.NVMe.Controller.SmartGetAttributes output."""
    try:
        parsed = json.loads(stdout)
        attrs = parsed["data"][0]
    except (ValueError, TypeError, KeyError, IndexError):
        return None
    if not isinstance(attrs, dict):
        return None

    def _int(name: str) -> int | None:
        val = _prop(attrs, name)
        return int(val) if isinstance(val, int) and not isinstance(val, bool) else None

    return {
        "nvme_avail_spare": _int("avail_spare"),
        "nvme_spare_thresh": _int("spare_thresh"),
        "nvme_percent_used": _int("percent_used"),
        "nvme_media_errors": _int("media_errors"),
        "nvme_wctemp_k": _int("wctemp"),
        "nvme_cctemp_k": _int("cctemp"),
    }


def parse_ata_attributes(stdout: str) -> dict | None:
    """Parse org.freedesktop.UDisks2.Drive.Ata.SmartGetAttributes (a(ysqiiixia{sv})).

    Extracts sector counts for ID 5 (reallocated), ID 197 (current pending), and ID 198
    (offline uncorrectable). pretty_unit == 3 means sectors; 1 means dimensionless count.
    """
    try:
        parsed = json.loads(stdout)
        rows = parsed["data"][0]
    except (ValueError, TypeError, KeyError, IndexError):
        return None
    if not isinstance(rows, list):
        return None
    out: dict[str, int | None] = {
        "ata_reallocated": None,
        "ata_pending": None,
        "ata_uncorrectable": None,
    }
    id_map = {5: "ata_reallocated", 197: "ata_pending", 198: "ata_uncorrectable"}
    for row in rows:
        if not isinstance(row, list) or len(row) < 8:
            continue
        attr_id, pretty, unit = row[0], row[6], row[7]
        if attr_id in id_map and isinstance(pretty, int) and unit in (1, 3) and pretty >= 0:
            out[id_map[attr_id]] = pretty
    return out


# ---- Safe bounded directory measurement (no symlink following, no cross-FS, strict deadline)


def measure_dir(path: Path, expected_dev: int, deadline: float) -> dict:
    """Measure regular-file disk usage under `path` on `expected_dev` within `deadline`.

    Never follows symlinks and never crosses into another filesystem (st_dev != expected_dev).
    Hardlinks within the same directory walk are counted once by (st_dev, st_ino).
    """
    try:
        info = os.lstat(path)
    except PermissionError:
        return {
            "bytes": None,
            "partial": False,
            "unreadable_dirs": 1,
            "status": "permission_denied",
        }
    except OSError:
        return {"bytes": None, "partial": False, "unreadable_dirs": 0, "status": "unreadable"}
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_dev != expected_dev:
        return {"bytes": None, "partial": False, "unreadable_dirs": 0, "status": "unreadable"}

    total = 0
    partial = False
    unreadable_dirs = 0
    seen_inodes: set[tuple[int, int]] = set()
    stack: list[Path] = [path]
    steps = 0

    while stack:
        if time.monotonic() >= deadline:
            partial = True
            break
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    steps += 1
                    if steps & 255 == 0 and time.monotonic() >= deadline:
                        partial = True
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if st.st_dev != expected_dev:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(Path(entry.path))
                    elif stat.S_ISREG(st.st_mode):
                        key = (st.st_dev, st.st_ino)
                        if st.st_nlink > 1:
                            if key in seen_inodes:
                                continue
                            seen_inodes.add(key)
                        # st_blocks is in 512-byte sectors (reflects sparse files honestly).
                        total += st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size
        except PermissionError:
            unreadable_dirs += 1
            if current == path:
                return {
                    "bytes": None,
                    "partial": False,
                    "unreadable_dirs": 1,
                    "status": "permission_denied",
                }
        except OSError:
            unreadable_dirs += 1
        if partial:
            break

    return {
        "bytes": total,
        "partial": partial,
        "unreadable_dirs": unreadable_dirs,
        "status": "timeout" if partial and total == 0 else "ok",
    }


def _candidate_places(home: Path) -> list[tuple[str, str, Path]]:
    xdg_cache = Path(os.environ.get("XDG_CACHE_HOME") or (home / ".cache"))
    xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (home / ".local" / "share"))
    return [
        ("journal", "System journal logs", Path("/var/log/journal")),
        ("dnf5_cache", "DNF5 package cache", Path("/var/cache/libdnf5")),
        ("dnf_cache", "DNF package cache", Path("/var/cache/dnf")),
        ("apt_cache", "APT package cache", Path("/var/cache/apt/archives")),
        ("pacman_cache", "Pacman package cache", Path("/var/cache/pacman/pkg")),
        ("podman_user", "User container storage (Podman)", xdg_data / "containers" / "storage"),
        ("podman_system", "System container storage (Podman)", Path("/var/lib/containers/storage")),
        ("docker_system", "Docker storage", Path("/var/lib/docker")),
        ("docker_user", "User Docker storage", xdg_data / "docker"),
        ("user_cache", "User caches", xdg_cache),
        ("trash", "User trash", xdg_data / "Trash"),
    ]


def _measure_big_places(
    filling_mounts: dict[int, str],
    journal_bytes: int | None,
    *,
    home: Path | None = None,
    per_budget: float = BIG_PLACE_PER_BUDGET_S,
    total_budget: float = BIG_PLACE_TOTAL_BUDGET_S,
) -> list[dict]:
    """Measure known big directories residing on any filling filesystem within strict time caps."""
    if not filling_mounts:
        return []
    overall_deadline = time.monotonic() + total_budget
    found: list[dict] = []
    for place_id, label, path in _candidate_places(home or Path.home()):
        if time.monotonic() >= overall_deadline:
            break
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            continue
        if st.st_dev not in filling_mounts:
            continue
        mountpoint = filling_mounts[st.st_dev]
        if place_id == "journal" and journal_bytes is not None:
            found.append(
                {
                    "id": place_id,
                    "label": label,
                    "mountpoint": mountpoint,
                    "path": str(path),
                    "bytes": journal_bytes,
                    "partial": False,
                    "unreadable_dirs": 0,
                    "status": "ok",
                }
            )
            continue
        deadline = min(overall_deadline, time.monotonic() + per_budget)
        result = measure_dir(path, st.st_dev, deadline)
        found.append(
            {
                "id": place_id,
                "label": label,
                "mountpoint": mountpoint,
                "path": str(path),
                "bytes": result["bytes"],
                "partial": result["partial"],
                "unreadable_dirs": result["unreadable_dirs"],
                "status": result["status"],
            }
        )
    return found


# ---- Sysfs readers


def _read_zram_sysfs(root: Path = Path("/sys/block")) -> list[dict]:
    devices = []
    try:
        entries = sorted(root.glob("zram*")) if root.is_dir() else []
    except OSError:
        return []
    for folder in entries:
        disksize_text = (_read_small(folder / "disksize") or "").strip()
        disksize = int(disksize_text) if disksize_text.isdigit() else 0
        if disksize == 0:
            continue
        mm_stat = (_read_small(folder / "mm_stat") or "").strip()
        comp_raw = (_read_small(folder / "comp_algorithm") or "").strip()
        algo_match = re.search(r"\[([^\]]+)\]", comp_raw)
        devices.append(
            {
                "name": folder.name,
                "disksize": disksize,
                "algorithm": algo_match[1] if algo_match else "",
                "mm_stat": mm_stat,
            }
        )
    return devices


def _read_btrfs_sysfs(root: Path = Path("/sys/fs/btrfs")) -> dict | None:
    """Aggregate unprivileged btrfs missing/error counters from sysfs without storing UUIDs."""
    try:
        if not root.is_dir():
            return None
        fs_dirs = [p for p in root.iterdir() if p.is_dir() and (p / "devinfo").is_dir()]
    except OSError:
        return None
    if not fs_dirs:
        return None
    missing = 0
    errors: dict[str, int] = {}
    for fs_dir in fs_dirs:
        try:
            dev_dirs = list((fs_dir / "devinfo").iterdir())
        except OSError:
            continue
        for dev_dir in dev_dirs:
            miss = (_read_small(dev_dir / "missing") or "").strip()
            if miss == "1":
                missing += 1
            stat_text = _read_small(dev_dir / "error_stats") or ""
            for line in stat_text.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    errors[parts[0]] = errors.get(parts[0], 0) + int(parts[1])
    return {"missing_devices": missing, "errors": errors}


def _dedupe_filesystems(df_rows: list[dict], mounts: list[dict]) -> list[dict]:
    """Combine mounts sharing one underlying filesystem (e.g. btrfs subvolumes, bind mounts)."""
    by_target = {m["mountpoint"]: m for m in mounts}
    grouped: dict[str, dict] = {}
    for row in df_rows:
        target = row["target"]
        mount = by_target.get(target)
        key = mount["dev_id"] if mount else f"{row['fstype']}:{target}"
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = {**row, "also_mounted": []}
        else:
            # Prefer the shorter mountpoint (e.g. `/` over `/home`).
            if (len(target), target) < (len(existing["target"]), existing["target"]):
                existing["also_mounted"].append(existing["target"])
                existing["target"] = target
            else:
                existing["also_mounted"].append(target)
    for item in grouped.values():
        item["also_mounted"] = sorted(set(item["also_mounted"]))
    return sorted(grouped.values(), key=lambda r: (len(r["target"]), r["target"]))


# ---- Collect


def collect() -> dict:
    """Read storage state without root. This is the only function that touches the host."""
    commands = {
        "df": probe.DF_STORAGE_ARGV,
        "findmnt_verify": probe.FINDMNT_VERIFY_ARGV,
        "journal_io": probe.JOURNAL_IO_ERRORS_ARGV,
        "journal_size": JOURNAL_SIZE_COMMAND,
        "disk_kinds": DISK_KINDS_COMMAND,
        "fstrim": FSTRIM_COMMAND,
        "udisks": probe.UDISKS_OBJECTS_ARGV,
    }
    with ThreadPoolExecutor(max_workers=7) as pool:
        futures = {name: pool.submit(probe.run, cmd) for name, cmd in commands.items()}
        reader_future = pool.submit(_log_reader)

    results = {name: future.result() for name, future in futures.items()}
    log_reader = reader_future.result()

    # Parse UDisks2 immediately and discard raw JSON + D-Bus paths so serials never enter snapshots.
    udisks_res = results["udisks"]
    drives: list[dict] = []
    udisks_parsed_ok = False
    if udisks_res.ok and udisks_res.stdout.strip():
        parsed = parse_udisks_objects(udisks_res.stdout)
        if parsed is not None:
            udisks_parsed_ok = True
            drives, queries = parsed
            for idx, drive_path, iface in queries:
                try:
                    attr_res = probe.udisks_smart_attributes(drive_path, iface)
                except probe.NotAllowed:
                    drives[idx]["attrs_status"] = "unsupported"
                    continue
                if attr_res.ok:
                    extra = (
                        parse_nvme_attributes(attr_res.stdout)
                        if iface.endswith("NVMe.Controller")
                        else parse_ata_attributes(attr_res.stdout)
                    )
                    if extra is not None:
                        drives[idx].update(extra)
                        drives[idx]["attrs_status"] = "ok"
                    else:
                        drives[idx]["attrs_status"] = "failed"
                elif attr_res.failure == "permission_denied":
                    drives[idx]["attrs_status"] = "permission_denied"
                else:
                    drives[idx]["attrs_status"] = "failed"

    files = {
        "mountinfo": _read_small("/proc/self/mountinfo"),
        "fstab": _read_small("/etc/fstab"),
        "mdstat": _read_small("/proc/mdstat"),
        "swaps": _read_small("/proc/swaps"),
        "meminfo": _read_small("/proc/meminfo"),
    }

    mounts = parse_mountinfo(files["mountinfo"] or "")
    df_rows = parse_df(results["df"].stdout) if results["df"].ok else []
    real_fs = _dedupe_filesystems(df_rows, mounts)

    # Probe each distinct mounted btrfs filesystem once (only via validated probe functions).
    btrfs_data: dict[str, dict] = {}
    btrfs_mounts = [fs["target"] for fs in real_fs if fs["fstype"] == "btrfs"]
    if not btrfs_mounts:
        # Fallback to mountinfo if df failed.
        seen_btrfs: set[str] = set()
        for m in mounts:
            if m["fstype"] == "btrfs" and m["dev_id"] not in seen_btrfs:
                seen_btrfs.add(m["dev_id"])
                btrfs_mounts.append(m["mountpoint"])
    for mp in btrfs_mounts:
        if not probe.valid_mountpoint(mp):
            continue
        usage_res = probe.btrfs_usage(mp)
        stats_res = probe.btrfs_device_stats(mp)
        btrfs_data[mp] = {
            "usage": _source_dict(usage_res),
            "device_stats": _source_dict(stats_res),
        }

    # Measure usual big places ONLY on filesystems that are filling.
    filling_devs: dict[int, str] = {}
    for fs in real_fs:
        is_filling = fs["use_pct"] is not None and fs["use_pct"] >= SPACE_FILLING_PCT
        if not is_filling and fs["fstype"] == "btrfs" and fs["target"] in btrfs_data:
            usage = parse_btrfs_usage(btrfs_data[fs["target"]]["usage"]["stdout"])
            if usage and _btrfs_pressure(usage):
                is_filling = True
        if is_filling:
            try:
                filling_devs[os.lstat(fs["target"]).st_dev] = fs["target"]
            except OSError:
                continue

    journal_bytes = (
        parse_journal_size(results["journal_size"].stdout) if results["journal_size"].ok else None
    )
    big_places = _measure_big_places(filling_devs, journal_bytes)

    sources = {name: _source_dict(res) for name, res in results.items() if name != "udisks"}
    sources["udisks"] = {
        **_source_dict(udisks_res, include_stdout=False),
        "parsed_ok": udisks_parsed_ok,
    }

    return {
        "schema": SNAPSHOT_SCHEMA,
        "kind": "storage",
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": system_host.describe(),
        "log_reader": log_reader,
        "has_gio": shutil.which("gio") is not None,
        "sources": sources,
        "files": files,
        "zram": _read_zram_sysfs(),
        "btrfs": btrfs_data,
        "btrfs_sysfs": _read_btrfs_sysfs(),
        "drives": drives,
        "big_places": big_places,
    }


# ---- Snapshot validation


class BadSnapshot(ValueError):
    """A saved snapshot can't be used."""


_REQUIRED_SOURCES = (
    "df",
    "findmnt_verify",
    "journal_io",
    "journal_size",
    "disk_kinds",
    "fstrim",
    "udisks",
)


def check_snapshot(data: object) -> dict:
    """Validate an untrusted storage snapshot before judging it."""
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot("This isn't an Athena snapshot of storage.")
    if data.get("kind") != "storage":
        raise BadSnapshot("This snapshot isn't of storage.")
    sources = data.get("sources")
    if not isinstance(sources, dict) or not isinstance(data.get("files"), dict):
        raise BadSnapshot("This snapshot is missing its storage data.")
    for name in _REQUIRED_SOURCES:
        source = sources.get(name)
        if not isinstance(source, dict):
            raise BadSnapshot(f"This snapshot is missing its {name} data.")
        if name != "udisks" and not isinstance(source.get("stdout"), str):
            raise BadSnapshot(f"This snapshot has unreadable {name} data.")
    if not isinstance(data.get("host"), dict):
        raise BadSnapshot("This snapshot doesn't say which system it's from.")
    if not isinstance(data.get("drives", []), list):
        raise BadSnapshot("This snapshot has unreadable drive data.")
    return data


# ---- Pure judging helpers


def _btrfs_pressure(usage: dict) -> str:
    """Return 'high', 'medium', or '' for btrfs allocation/metadata ENOSPC pressure."""
    ov = usage["overall"]
    size = ov.get("device_size", 0)
    allocated = ov.get("device_allocated", 0)
    unalloc = ov.get("device_unallocated", 0)
    meta = usage["groups"].get("metadata")
    meta_ratio = (meta["used"] / meta["size"]) if meta and meta["size"] > 0 else 0.0
    alloc_ratio = (allocated / size) if size > 0 else 0.0
    if unalloc < BTRFS_LOW_UNALLOC_BYTES and alloc_ratio >= BTRFS_ALLOC_HIGH_RATIO:
        return "high" if meta_ratio >= BTRFS_META_HIGH_RATIO else "medium"
    if meta_ratio >= BTRFS_META_HIGH_RATIO and unalloc < BTRFS_TIGHT_UNALLOC_BYTES:
        return "medium"
    return ""


def _cleanup_action(place: dict, has_gio: bool) -> Action | None:
    """Exact cleanup command for one measured big place."""
    pid = place.get("id", "")
    path = str(place.get("path", ""))
    safe_path = (
        bool(_SAFE_CLEANUP_PATH.fullmatch(path)) and ".." not in path.split("/") and path != "/"
    )
    fixed: dict[str, tuple[str, str, tuple[str, ...], str, bool]] = {
        "journal": (
            "vacuum_journal",
            "Keep only the newest 500 MB of system logs",
            ("sudo", "journalctl", "--vacuum-size=500M"),
            "destructive",
            True,
        ),
        "dnf5_cache": (
            "clean_dnf",
            "Clear DNF package cache",
            ("sudo", "dnf", "clean", "all"),
            "system_change",
            True,
        ),
        "dnf_cache": (
            "clean_dnf",
            "Clear DNF package cache",
            ("sudo", "dnf", "clean", "all"),
            "system_change",
            True,
        ),
        "apt_cache": (
            "clean_apt",
            "Clear downloaded APT package files",
            ("sudo", "apt-get", "clean"),
            "system_change",
            True,
        ),
        "pacman_cache": (
            "clean_pacman",
            "Remove uninstalled packages from pacman cache",
            ("sudo", "pacman", "-Sc"),
            "system_change",
            True,
        ),
        "podman_user": (
            "prune_podman_user",
            "Remove unused rootless Podman containers and images",
            ("podman", "system", "prune"),
            "destructive",
            False,
        ),
        "podman_system": (
            "prune_podman_system",
            "Remove unused system Podman containers and images",
            ("sudo", "podman", "system", "prune"),
            "destructive",
            True,
        ),
        "docker_system": (
            "prune_docker",
            "Remove unused Docker containers, networks and dangling images",
            ("sudo", "docker", "system", "prune"),
            "destructive",
            True,
        ),
        "docker_user": (
            "prune_docker_user",
            "Remove unused Docker containers, networks and dangling images",
            ("docker", "system", "prune"),
            "destructive",
            False,
        ),
    }
    if pid in fixed:
        aid, title, cmd, effect, root = fixed[pid]
        return Action(aid, title, cmd, effect, needs_root=root)  # type: ignore[arg-type]
    if pid == "trash":
        if has_gio:
            return Action(
                "empty_trash", "Empty your trash", ("gio", "trash", "--empty"), "destructive"
            )
        if safe_path:
            return Action(
                "empty_trash",
                "Delete files in your trash",
                ("find", f"{path}/files", "-mindepth", "1", "-delete"),
                "destructive",
            )
    if pid == "user_cache" and safe_path:
        return Action(
            "prune_cache",
            "Delete cache files not modified in over 30 days",
            ("find", path, "-mindepth", "1", "-mtime", "+30", "-delete"),
            "destructive",
        )
    return None


def _judge_filesystems(snapshot: dict, mounts: list[dict]) -> tuple[list[Finding], list[Check]]:
    findings: list[Finding] = []
    checks: list[Check] = []
    df_src = snapshot["sources"]["df"]
    df_failure = df_src.get("failure") or ""
    df_rows = parse_df(df_src.get("stdout", "")) if not df_failure else []

    if df_failure:
        status = "unsupported" if df_failure == "missing_program" else "failed"
        checks.append(Check("sys.storage.space", status, df_failure))
        return findings, checks
    if not df_rows:
        checks.append(Check("sys.storage.space", "failed", "empty"))
        return findings, checks

    checks.append(Check("sys.storage.space", "ran"))
    real_fs = _dedupe_filesystems(df_rows, mounts)
    btrfs_map = snapshot.get("btrfs") if isinstance(snapshot.get("btrfs"), dict) else {}
    btrfs_any_needs_root = False
    btrfs_missing_cli = False

    for fs in real_fs:
        mp = _one_line(fs["target"], 120)
        also = [_one_line(p, 120) for p in fs["also_mounted"]]
        mp_label = f"{mp} (also {', '.join(also)})" if also else mp
        fstype = _one_line(fs["fstype"], 32)
        pct = fs["use_pct"]
        pct_text = f"{pct}%" if pct is not None else "?%"
        inode_text = (
            f", inodes {fs['inode_pct']}%"
            if fs["itotal"] > 0 and fs["inode_pct"] is not None
            else ""
        )
        title = (
            f"{mp_label} ({fstype}): {_fmt_bytes(fs['used'])} / {_fmt_bytes(fs['size'])} "
            f"({pct_text}, {_fmt_bytes(fs['avail'])} free{inode_text})"
        )
        detail_parts: list[str] = []
        fs_ev: list[Evidence] = [
            Evidence("df", "excerpt", "mountpoint", text=mp_label, trust="external"),
            Evidence("df", "excerpt", "fstype", text=fstype, trust="external"),
            Evidence("df", "metric", "used_bytes", fs["used"], "B"),
            Evidence("df", "metric", "size_bytes", fs["size"], "B"),
            Evidence("df", "metric", "avail_bytes", fs["avail"], "B"),
        ]
        if pct is not None:
            fs_ev.append(Evidence("df", "metric", "use_pct", pct, "%"))
        if fs["itotal"] > 0 and fs["inode_pct"] is not None:
            fs_ev.append(Evidence("df", "metric", "inode_pct", fs["inode_pct"], "%"))
            detail_parts.append(
                f"Inodes: {fs['iused']} of {fs['itotal']} used ({fs['inode_pct']}%)."
            )
        else:
            detail_parts.append(
                "Inodes are allocated dynamically (or not tracked) on this filesystem."
            )

        btrfs_usage_parsed = None
        if fs["fstype"] == "btrfs":
            entry = btrfs_map.get(fs["target"], {})
            u_src = entry.get("usage") if isinstance(entry, dict) else None
            if isinstance(u_src, dict):
                u_fail = u_src.get("failure") or ""
                if u_fail == "missing_program":
                    btrfs_missing_cli = True
                    detail_parts.append(
                        "btrfs-progs isn't installed, so space comes only from df "
                        "(statfs estimate)."
                    )
                elif not u_fail:
                    btrfs_usage_parsed = parse_btrfs_usage(u_src.get("stdout", ""))
                    if btrfs_usage_parsed:
                        ov = btrfs_usage_parsed["overall"]
                        meta = btrfs_usage_parsed["groups"].get("metadata")
                        meta_str = (
                            f", metadata {_fmt_bytes(meta['used'])}/"
                            f"{_fmt_bytes(meta['size'])} ({meta['profile']})"
                            if meta
                            else ""
                        )
                        min_str = (
                            f", min free {_fmt_bytes(ov['free_min'])}" if "free_min" in ov else ""
                        )
                        detail_parts = [
                            f"btrfs: allocated {_fmt_bytes(ov.get('device_allocated', 0))}/"
                            f"{_fmt_bytes(ov.get('device_size', 0))}, unallocated "
                            f"{_fmt_bytes(ov.get('device_unallocated', 0))}{min_str}{meta_str}."
                        ]
                        fs_ev.append(
                            Evidence(
                                "btrfs",
                                "metric",
                                "device_unallocated",
                                ov.get("device_unallocated", 0),
                                "B",
                            )
                        )
                        if btrfs_usage_parsed["needs_root_detail"]:
                            btrfs_any_needs_root = True
                            detail_parts.append(
                                "btrfs filesystem usage ran without root, so per-device chunk "
                                "layout and RAID5/6 figures need root."
                            )

        findings.append(
            Finding(
                "sys.storage.filesystem",
                f"fs_info:{mp}",
                DOMAIN,
                "info",
                "certain",
                "Read from df and /proc/self/mountinfo.",
                title,
                " ".join(detail_parts),
                tuple(fs_ev),
                (),
                (),
                True,
            )
        )

        if pct is not None and pct >= SPACE_FILLING_PCT:
            sev = (
                "high" if pct >= SPACE_CRIT_PCT else ("medium" if pct >= SPACE_WARN_PCT else "low")
            )
            findings.append(
                Finding(
                    "sys.storage.space_low",
                    f"fs:{mp}",
                    DOMAIN,
                    sev,
                    "certain",
                    "Read from df.",
                    f"{mp} is {pct}% full ({_fmt_bytes(fs['avail'])} free)",
                    "When a filesystem fills up, updates, logs and apps start failing. Check the "
                    "big places listed below before deleting anything by hand.",
                    (
                        Evidence("df", "metric", "use_pct", pct, "%"),
                        Evidence("df", "metric", "avail_bytes", fs["avail"], "B"),
                        Evidence("df", "excerpt", "mountpoint", text=mp, trust="external"),
                    ),
                    (),
                    (),
                    True,
                )
            )
        if fs["itotal"] > 0 and fs["inode_pct"] is not None and fs["inode_pct"] >= INODE_LOW_PCT:
            ipct = fs["inode_pct"]
            sev = (
                "high"
                if ipct >= INODE_CRIT_PCT
                else ("medium" if ipct >= INODE_WARN_PCT else "low")
            )
            findings.append(
                Finding(
                    "sys.storage.inodes_low",
                    f"inodes:{mp}",
                    DOMAIN,
                    sev,
                    "certain",
                    "Read from df.",
                    f"{mp} is using {ipct}% of its inodes ({fs['iavail']} left)",
                    "Running out of inodes stops new files being created even when gigabytes of "
                    "space are still free. It usually comes from a folder with hundreds of "
                    "thousands of tiny files.",
                    (
                        Evidence("df", "metric", "inode_pct", ipct, "%"),
                        Evidence("df", "metric", "iavail", fs["iavail"]),
                        Evidence("df", "excerpt", "mountpoint", text=mp, trust="external"),
                    ),
                    (),
                    (),
                    True,
                )
            )
        if btrfs_usage_parsed:
            pressure = _btrfs_pressure(btrfs_usage_parsed)
            if pressure:
                ov = btrfs_usage_parsed["overall"]
                actions = (
                    (
                        Action(
                            "btrfs_usage",
                            "See full per-device btrfs allocation",
                            ("sudo", "btrfs", "filesystem", "usage", mp),
                            "read_only",
                            needs_root=True,
                        ),
                    )
                    if probe.valid_mountpoint(mp)
                    else ()
                )
                findings.append(
                    Finding(
                        "sys.storage.btrfs_space",
                        f"btrfs_space:{mp}",
                        DOMAIN,
                        pressure,  # type: ignore[arg-type]
                        "certain",
                        "Read from btrfs filesystem usage.",
                        f"btrfs on {mp} has only "
                        f"{_fmt_bytes(ov.get('device_unallocated', 0))} unallocated",
                        "btrfs needs unallocated device space to allocate new metadata chunks. "
                        "Once it runs dry, writes can fail with 'No space left on device' even "
                        "when df still shows free space.",
                        (
                            Evidence(
                                "btrfs",
                                "metric",
                                "device_unallocated",
                                ov.get("device_unallocated", 0),
                                "B",
                            ),
                            Evidence(
                                "btrfs",
                                "metric",
                                "device_allocated",
                                ov.get("device_allocated", 0),
                                "B",
                            ),
                            Evidence("btrfs", "excerpt", "mountpoint", text=mp, trust="external"),
                        ),
                        actions,
                        (),
                        True,
                    )
                )

    if btrfs_any_needs_root:
        checks.append(Check("sys.storage.btrfs_chunks", "skipped", "needs_root"))
    elif btrfs_missing_cli:
        checks.append(Check("sys.storage.btrfs_chunks", "unsupported", "missing_program"))

    # Big places when any filesystem was filling.
    places = snapshot.get("big_places")
    if isinstance(places, list) and places:
        has_gio = bool(snapshot.get("has_gio", False))
        any_partial = any(isinstance(p, dict) and p.get("partial") for p in places)
        checks.append(Check("sys.storage.big_places", "ran"))
        if any_partial:
            checks.append(Check("sys.storage.big_places_complete", "skipped", "timeout"))
        measurable = [
            p
            for p in places
            if isinstance(p, dict)
            and isinstance(p.get("bytes"), int)
            and p["bytes"] >= BIG_PLACE_MIN_BYTES
        ]
        measurable.sort(key=lambda p: (-int(p["bytes"]), str(p.get("id", ""))))
        for place in measurable[:MAX_BIG_PLACES]:
            label = _one_line(str(place.get("label", place.get("id", "storage"))), 80)
            mp = _one_line(str(place.get("mountpoint", "/")), 80)
            size_text = _fmt_bytes(place["bytes"])
            prefix = "at least " if place.get("partial") else ""
            suffix = " (stopped at time limit)" if place.get("partial") else ""
            unreadable = int(place.get("unreadable_dirs") or 0)
            unreadable_note = (
                f" {unreadable} subfolder{'' if unreadable == 1 else 's'} "
                "couldn't be read without root."
                if unreadable > 0
                else ""
            )
            action = _cleanup_action(place, has_gio)
            findings.append(
                Finding(
                    "sys.storage.big_place",
                    f"big_place:{place.get('id', label)}:{mp}",
                    DOMAIN,
                    "low",
                    "likely" if place.get("partial") or unreadable else "certain",
                    "Measured on the filling filesystem without following links or crossing "
                    "mounts.",
                    f"{label} on {mp} uses {prefix}{size_text}{suffix}",
                    "This is one of the usual places that grows large on a filling filesystem."
                    + unreadable_note,
                    (
                        Evidence("big_places", "metric", "bytes", int(place["bytes"]), "B"),
                        Evidence("big_places", "excerpt", "label", text=label, trust="external"),
                        Evidence("big_places", "excerpt", "mountpoint", text=mp, trust="external"),
                    ),
                    (action,) if action else (),
                    (),
                    True,
                )
            )
        denied = [
            p for p in places if isinstance(p, dict) and p.get("status") == "permission_denied"
        ]
        if denied:
            names = ", ".join(_one_line(str(p.get("label", p.get("id", ""))), 60) for p in denied)
            findings.append(
                Finding(
                    "sys.storage.big_place_unreadable",
                    "big_places:unreadable",
                    DOMAIN,
                    "info",
                    "certain",
                    "Checked permissions on the filling filesystem.",
                    f"Couldn't measure without root: {names}",
                    "These folders live on the filling filesystem, but your account can't read "
                    "inside them. They may still hold significant space.",
                    (
                        Evidence(
                            "big_places", "excerpt", "unreadable", text=names, trust="external"
                        ),
                    ),
                    (),
                    (),
                    True,
                )
            )
    return findings, checks


def _format_age(updated_epoch: int, collected_at: str) -> str:
    if updated_epoch <= 0:
        return "never"
    stamp = datetime.fromtimestamp(updated_epoch, UTC)
    iso = stamp.isoformat(timespec="seconds").replace("+00:00", "Z")
    try:
        now = datetime.fromisoformat(collected_at)
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
    except ValueError:
        return iso
    delta = int((now - stamp).total_seconds())
    if delta < 0:
        return iso
    if delta < 60:
        return f"{iso} ({delta}s ago)"
    if delta < 3600:
        return f"{iso} ({delta // 60}m ago)"
    if delta < 86400:
        return f"{iso} ({delta // 3600}h ago)"
    return f"{iso} ({delta // 86400}d ago)"


def _judge_disks(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    findings: list[Finding] = []
    checks: list[Check] = []
    udisks = snapshot["sources"]["udisks"]
    failure = udisks.get("failure") or ""
    if failure == "missing_program":
        return [], [Check("sys.storage.disk_health", "unsupported", "missing_program")]
    if failure == "service_unavailable":
        return [], [Check("sys.storage.disk_health", "unsupported", "no_udisks2")]
    if failure == "permission_denied":
        return [], [Check("sys.storage.disk_health", "skipped", "permission_denied")]
    if failure:
        return [], [Check("sys.storage.disk_health", "failed", failure)]
    if not udisks.get("parsed_ok"):
        return [], [Check("sys.storage.disk_health", "failed", "unreadable")]

    drives = snapshot.get("drives") or []
    if not drives:
        return [], [Check("sys.storage.disk_health", "unsupported", "no_drives")]

    collected_at = str(snapshot.get("collected_at", ""))
    model_counts: dict[str, int] = {}
    for d in drives:
        if isinstance(d, dict):
            base = _one_line(str(d.get("model") or d.get("vendor") or "unknown drive"), 100)
            model_counts[base] = model_counts.get(base, 0) + 1
    seen_models: dict[str, int] = {}
    any_smart_read = False
    any_smart_missing = False
    any_attrs_failed = False

    for d in drives:
        if not isinstance(d, dict):
            continue
        base = _one_line(str(d.get("model") or d.get("vendor") or "unknown drive"), 100)
        seen_models[base] = seen_models.get(base, 0) + 1
        label = f"{base} (#{seen_models[base]})" if model_counts.get(base, 0) > 1 else base
        kind = str(d.get("kind", "other"))
        rot = d.get("rotation_rate", -1)
        is_hdd = isinstance(rot, int) and rot > 0
        updated = int(d.get("smart_updated") or 0)
        supported = d.get("smart_supported")
        enabled = d.get("smart_enabled")
        size_bytes = int(d.get("size_bytes") or 0)
        size_str = f" ({_fmt_bytes(size_bytes)})" if size_bytes > 0 else ""

        if kind == "other" or not supported or not enabled or updated <= 0:
            any_smart_missing = True
            why = (
                "UDisks2 exposes no SMART interface for this drive."
                if kind == "other"
                else (
                    "SMART is not supported or is disabled on this drive."
                    if not supported or not enabled
                    else "UDisks2 has not read SMART data for this drive yet."
                )
            )
            findings.append(
                Finding(
                    "sys.storage.disk_no_smart",
                    f"disk:{label}",
                    DOMAIN,
                    "info",
                    "certain",
                    "Read from UDisks2 over D-Bus.",
                    f"{label}{size_str}: SMART health not available",
                    why + " Health cannot be confirmed without SMART.",
                    (Evidence("udisks", "excerpt", "model", text=label, trust="external"),),
                    (),
                    (),
                    True,
                )
            )
            continue

        any_smart_read = True
        when = _format_age(updated, collected_at)
        stale = False
        try:
            now = datetime.fromisoformat(collected_at)
            if now.tzinfo is None:
                now = now.replace(tzinfo=UTC)
            stale = (
                now - datetime.fromtimestamp(updated, UTC)
            ).total_seconds() > SMART_STALE_SECONDS
        except ValueError:
            pass

        temp_k = d.get("temperature_k")
        temp_c = (
            round(float(temp_k) - 273.15, 1)
            if isinstance(temp_k, int | float) and temp_k > 0
            else None
        )
        attrs_status = str(d.get("attrs_status") or "")
        if attrs_status in ("failed", "permission_denied"):
            any_attrs_failed = True

        # Build drive summary line (never claims "healthy" if problems exist or attrs failed).
        parts: list[str] = [f"last read {when}"]
        ev: list[Evidence] = [
            Evidence("udisks", "excerpt", "model", text=label, trust="external"),
            Evidence("udisks", "metric", "smart_updated", updated, "epoch_s"),
        ]
        if temp_c is not None:
            parts.append(f"{temp_c:.0f} C")
            ev.append(Evidence("udisks", "metric", "temperature_c", temp_c, "C"))

        problems = False

        if kind == "nvme":
            warnings = [w for w in (d.get("nvme_critical_warnings") or []) if isinstance(w, str)]
            spare = d.get("nvme_avail_spare")
            spare_thresh = d.get("nvme_spare_thresh")
            wear = d.get("nvme_percent_used")
            media_errs = d.get("nvme_media_errors")
            wctemp_k = d.get("nvme_wctemp_k")
            cctemp_k = d.get("nvme_cctemp_k")
            if isinstance(spare, int):
                parts.append(f"spare {spare}%")
                ev.append(Evidence("udisks", "metric", "avail_spare_pct", spare, "%"))
            if isinstance(wear, int):
                parts.append(f"wear {wear}%")
                ev.append(Evidence("udisks", "metric", "percent_used", wear, "%"))
            if isinstance(media_errs, int) and media_errs > 0:
                parts.append(f"{media_errs} media errors")
                ev.append(Evidence("udisks", "metric", "media_errors", media_errs))

            if warnings:
                problems = True
                w_text = ", ".join(_one_line(w, 40) for w in warnings)
                findings.append(
                    Finding(
                        "sys.storage.nvme_critical_warning",
                        f"nvme_warn:{label}",
                        DOMAIN,
                        "high",
                        "certain",
                        "Reported by UDisks2 NVMe.Controller SmartCriticalWarning.",
                        f"{label}: NVMe critical warning ({w_text})",
                        "The NVMe controller itself is flagging a hardware fault. Back up "
                        "important files right away and inspect the full SMART log.",
                        (
                            Evidence("udisks", "excerpt", "model", text=label, trust="external"),
                            Evidence(
                                "udisks", "excerpt", "warnings", text=w_text, trust="external"
                            ),
                        ),
                        (),
                        (),
                        True,
                    )
                )
            if isinstance(spare, int) and isinstance(spare_thresh, int) and spare_thresh > 0:
                if spare <= spare_thresh:
                    problems = True
                    findings.append(
                        Finding(
                            "sys.storage.nvme_spare_low",
                            f"nvme_spare:{label}",
                            DOMAIN,
                            "high",
                            "certain",
                            "NVMe available spare is at or below the drive's own spare threshold.",
                            f"{label}: NVMe spare blocks at {spare}% (threshold {spare_thresh}%)",
                            "Reserve flash blocks are nearly exhausted. Back up your data and plan "
                            "to replace the drive.",
                            (
                                Evidence(
                                    "udisks", "excerpt", "model", text=label, trust="external"
                                ),
                                Evidence("udisks", "metric", "avail_spare_pct", spare, "%"),
                                Evidence("udisks", "metric", "spare_thresh_pct", spare_thresh, "%"),
                            ),
                            (),
                            (),
                            True,
                        )
                    )
                elif spare <= spare_thresh + NVME_SPARE_MARGIN:
                    problems = True
                    findings.append(
                        Finding(
                            "sys.storage.nvme_spare_low",
                            f"nvme_spare:{label}",
                            DOMAIN,
                            "medium",
                            "certain",
                            "NVMe available spare is close to the drive's own spare threshold.",
                            f"{label}: NVMe spare blocks down to {spare}% "
                            f"(threshold {spare_thresh}%)",
                            "Reserve flash blocks are getting low. Keep current backups.",
                            (
                                Evidence(
                                    "udisks", "excerpt", "model", text=label, trust="external"
                                ),
                                Evidence("udisks", "metric", "avail_spare_pct", spare, "%"),
                                Evidence("udisks", "metric", "spare_thresh_pct", spare_thresh, "%"),
                            ),
                            (),
                            (),
                            True,
                        )
                    )
            if isinstance(wear, int) and wear >= NVME_WEAR_LOW:
                problems = True
                sev = (
                    "high"
                    if wear >= NVME_WEAR_CRIT
                    else ("medium" if wear >= NVME_WEAR_WARN else "low")
                )
                findings.append(
                    Finding(
                        "sys.storage.nvme_wear",
                        f"nvme_wear:{label}",
                        DOMAIN,
                        sev,
                        "certain",
                        "NVMe Percentage Used estimate from UDisks2 SmartGetAttributes.",
                        f"{label}: NVMe endurance wear is at {wear}%",
                        "100% means the drive has reached its rated write endurance (values can "
                        "pass 100%). Watch spare blocks and keep backups.",
                        (
                            Evidence("udisks", "excerpt", "model", text=label, trust="external"),
                            Evidence("udisks", "metric", "percent_used", wear, "%"),
                        ),
                        (),
                        (),
                        True,
                    )
                )
            if isinstance(media_errs, int) and media_errs > 0:
                problems = True
                findings.append(
                    Finding(
                        "sys.storage.nvme_media_errors",
                        f"nvme_media:{label}",
                        DOMAIN,
                        "high" if media_errs >= 10 else "medium",
                        "certain",
                        "NVMe unrecovered media and data integrity errors from UDisks2.",
                        f"{label}: {media_errs} NVMe media error{'' if media_errs == 1 else 's'}",
                        "The controller recorded unrecovered data integrity errors. Back up "
                        "important data and watch whether this count climbs.",
                        (
                            Evidence("udisks", "excerpt", "model", text=label, trust="external"),
                            Evidence("udisks", "metric", "media_errors", media_errs),
                        ),
                        (),
                        (),
                        True,
                    )
                )
            warn_c = (
                (wctemp_k - 273.15)
                if isinstance(wctemp_k, int) and wctemp_k > 0
                else SSD_TEMP_WARN_C
            )
            crit_c = (
                (cctemp_k - 273.15)
                if isinstance(cctemp_k, int) and cctemp_k > 0
                else SSD_TEMP_CRIT_C
            )
        else:
            # ATA drive
            failing = bool(d.get("smart_failing"))
            n_fail = int(d.get("smart_num_attrs_failing") or 0)
            bad = d.get("smart_bad_sectors")
            realloc = d.get("ata_reallocated")
            pending = d.get("ata_pending")
            uncorr = d.get("ata_uncorrectable")
            if failing or n_fail > 0:
                problems = True
                findings.append(
                    Finding(
                        "sys.storage.smart_failing",
                        f"smart_fail:{label}",
                        DOMAIN,
                        "high",
                        "certain",
                        "Reported by UDisks2 Drive.Ata SMART assessment.",
                        f"{label}: SMART reports this disk is failing",
                        f"SMART failing={failing}, failing attributes={n_fail}. Back up your files "
                        "immediately and replace the drive.",
                        (
                            Evidence("udisks", "excerpt", "model", text=label, trust="external"),
                            Evidence("udisks", "metric", "smart_num_attrs_failing", n_fail),
                        ),
                        (),
                        (),
                        True,
                    )
                )
            sector_bits = []
            if isinstance(pending, int) and pending > 0:
                sector_bits.append(f"{pending} pending")
            if isinstance(realloc, int) and realloc > 0:
                sector_bits.append(f"{realloc} reallocated")
            if isinstance(uncorr, int) and uncorr > 0:
                sector_bits.append(f"{uncorr} uncorrectable")
            if not sector_bits and isinstance(bad, int) and bad > 0:
                sector_bits.append(f"{bad} bad")
            if sector_bits:
                problems = True
                severe = (
                    (isinstance(pending, int) and pending > 0)
                    or (isinstance(uncorr, int) and uncorr > 0)
                    or (isinstance(realloc, int) and realloc >= 10)
                    or (isinstance(bad, int) and bad >= 10)
                )
                findings.append(
                    Finding(
                        "sys.storage.smart_sectors",
                        f"smart_sectors:{label}",
                        DOMAIN,
                        "high" if severe else "medium",
                        "certain",
                        "Reported by UDisks2 ATA SMART attributes.",
                        f"{label}: {', '.join(sector_bits)} sector(s)",
                        "Pending and uncorrectable sectors mean the drive failed to read data; "
                        "reallocated sectors mean spare sectors already replaced bad ones. Back up "
                        "important files and monitor for growth.",
                        (
                            Evidence("udisks", "excerpt", "model", text=label, trust="external"),
                            *(
                                (Evidence("udisks", "metric", "pending_sectors", pending),)
                                if isinstance(pending, int)
                                else ()
                            ),
                            *(
                                (Evidence("udisks", "metric", "reallocated_sectors", realloc),)
                                if isinstance(realloc, int)
                                else ()
                            ),
                            *(
                                (Evidence("udisks", "metric", "uncorrectable_sectors", uncorr),)
                                if isinstance(uncorr, int)
                                else ()
                            ),
                        ),
                        (),
                        (),
                        True,
                    )
                )
                parts.append(", ".join(sector_bits) + " sectors")
            warn_c = HDD_TEMP_WARN_C if is_hdd else SSD_TEMP_WARN_C
            crit_c = HDD_TEMP_CRIT_C if is_hdd else SSD_TEMP_CRIT_C

        if temp_c is not None and temp_c >= warn_c:
            problems = True
            sev = "high" if temp_c >= crit_c else "medium"
            findings.append(
                Finding(
                    "sys.storage.disk_temp",
                    f"disk_temp:{label}",
                    DOMAIN,
                    sev,
                    "certain",
                    "Temperature read from UDisks2 SMART data.",
                    f"{label} is running hot at {temp_c:.0f} C",
                    f"Warning threshold is {warn_c:.0f} C (critical {crit_c:.0f} C). "
                    "Sustained heat shortens drive life; check airflow and dust.",
                    (
                        Evidence("udisks", "excerpt", "model", text=label, trust="external"),
                        Evidence("udisks", "metric", "temperature_c", temp_c, "C"),
                    ),
                    (),
                    (),
                    True,
                )
            )

        attrs_note = ""
        if attrs_status == "permission_denied":
            attrs_note = " Detailed SMART attributes couldn't be read without more permission."
        elif attrs_status == "failed":
            attrs_note = " Detailed SMART attributes couldn't be read."
        stale_note = " SMART reading is over 7 days old." if stale else ""
        status_word = (
            "problems found (see above)"
            if problems
            else (
                "no SMART faults in summary (detailed attributes unread)"
                if attrs_note
                else "no SMART warnings reported"
            )
        )
        kind_label = "NVMe" if kind == "nvme" else "ATA"
        findings.append(
            Finding(
                "sys.storage.disk",
                f"disk:{label}",
                DOMAIN,
                "info",
                "likely" if stale or attrs_note else "certain",
                "Read from UDisks2 over D-Bus without root.",
                f"{label}{size_str}: {status_word}",
                f"{kind_label} SMART: {', '.join(parts)}.{stale_note}{attrs_note}",
                tuple(ev),
                (),
                (),
                True,
            )
        )

    if any_smart_read:
        checks.append(Check("sys.storage.disk_health", "ran"))
        if any_smart_missing:
            checks.append(
                Check("sys.storage.disk_health_other", "unsupported", "smart_unavailable")
            )
        if any_attrs_failed:
            checks.append(Check("sys.storage.disk_attributes", "failed", "unreadable"))
    else:
        checks.append(Check("sys.storage.disk_health", "unsupported", "smart_unavailable"))
    return findings, checks


def _judge_readonly(snapshot: dict, mounts: list[dict]) -> tuple[list[Finding], list[Check]]:
    if snapshot["files"].get("mountinfo") is None:
        return [], [Check("sys.storage.readonly_mounts", "failed", "unreadable")]
    checks = [Check("sys.storage.readonly_mounts", "ran")]
    fstab = parse_fstab(snapshot["files"].get("fstab") or "")
    journal_io = snapshot["sources"]["journal_io"].get("stdout", "")
    remount_logged = bool(
        re.search(r"Remounting filesystem read-only|Forced readonly", journal_io, re.IGNORECASE)
    )
    findings: list[Finding] = []
    seen_devs: set[str] = set()
    for m in mounts:
        if m["fstype"] not in WRITABLE_FSTYPES:
            continue
        if "ro" not in m["super_opts"]:
            continue
        if m["dev_id"] in seen_devs:
            continue
        seen_devs.add(m["dev_id"])
        mp = _one_line(m["mountpoint"], 120)
        fstab_opts = fstab.get(m["mountpoint"])
        configured_ro = fstab_opts is not None and "ro" in fstab_opts
        if configured_ro and not ("rw" in m["mount_opts"] or remount_logged):
            continue
        # Superblock switched to ro while mount still says rw, fstab says rw, or kernel logged it.
        forced = (
            "rw" in m["mount_opts"]
            or (fstab_opts is not None and not configured_ro)
            or remount_logged
        )
        fstype = _one_line(m["fstype"], 32)
        findings.append(
            Finding(
                "sys.storage.readonly_fs",
                f"ro:{mp}",
                DOMAIN,
                "high" if forced else "low",
                "certain" if forced else "possible",
                "Read from /proc/self/mountinfo and /etc/fstab.",
                f"{mp} ({fstype}) is mounted read-only"
                + (" (forced by the kernel)" if forced else ""),
                "The kernel flips a writable filesystem to read-only after an I/O or metadata "
                "error to prevent corruption. Check the kernel log and disk health before "
                "rebooting or running fsck."
                if forced
                else "This writable filesystem's superblock is read-only and isn't listed as "
                "read-only in /etc/fstab. That's fine if you mounted it read-only on purpose; "
                "otherwise check the kernel log.",
                (
                    Evidence("mountinfo", "excerpt", "mountpoint", text=mp, trust="external"),
                    Evidence("mountinfo", "excerpt", "fstype", text=fstype, trust="external"),
                ),
                (
                    Action(
                        "check_log",
                        "Read kernel log for errors",
                        ("journalctl", "-k", "-b", "--no-pager"),
                    ),
                ),
                (),
                True,
            )
        )
    return findings, checks


def _judge_kernel_io(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    src = snapshot["sources"]["journal_io"]
    failure = src.get("failure") or ""
    stdout = src.get("stdout", "")
    exit_code = src.get("exit_code")
    reader = bool(snapshot.get("log_reader", False))

    if failure == "missing_program":
        return [], [Check("sys.storage.kernel_io", "unsupported", "missing_program")]
    if failure == "permission_denied" or (not reader and not stdout.strip()):
        return [], [Check("sys.storage.kernel_io", "skipped", "cannot_read_logs")]
    # journalctl -g exits with 1 when zero lines match the pattern.
    if failure and not (failure == "failed" and exit_code == 1 and not stdout.strip()):
        return [], [Check("sys.storage.kernel_io", "failed", failure)]

    lines = [_scrub(line, 200) for line in stdout.splitlines() if line.strip()]
    checks = [Check("sys.storage.kernel_io", "ran")]
    if src.get("truncated"):
        checks.append(Check("sys.storage.kernel_io_more", "skipped", "output_truncated"))
    if not lines:
        return [], checks

    samples = list(dict.fromkeys(lines))[:5]
    return [
        Finding(
            "sys.storage.kernel_io_errors",
            "kernel_io",
            DOMAIN,
            "high",
            "certain",
            "Read from this boot's kernel journal.",
            f"Kernel logged {len(lines)} storage I/O error "
            f"line{'' if len(lines) == 1 else 's'} this boot",
            "Sample lines:\n"
            + "\n".join(samples)
            + "\nStorage errors in the kernel log point to a failing disk, cable, controller, or "
            "corrupted filesystem.",
            (
                Evidence("journal_io", "metric", "count", len(lines)),
                *(
                    Evidence("journal_io", "excerpt", "line", text=sample, trust="external")
                    for sample in samples
                ),
            ),
            (
                Action(
                    "read_kernel_log",
                    "Read this boot's kernel log",
                    ("journalctl", "-k", "-b", "--no-pager"),
                ),
            ),
            (),
            True,
        )
    ], checks


def _judge_mdraid(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    text = snapshot["files"].get("mdstat")
    if text is None:
        return [], [Check("sys.storage.mdraid", "unsupported", "no_md_driver")]
    arrays = parse_mdstat(text)
    checks = [Check("sys.storage.mdraid", "ran")]
    findings: list[Finding] = []
    for arr in arrays:
        name = _one_line(arr["name"], 32)
        degraded = (
            arr["state"] != "active"
            or arr["failed_members"] > 0
            or "_" in arr["slots"]
            or (
                arr["expected"] is not None
                and arr["active"] is not None
                and arr["active"] < arr["expected"]
            )
        )
        if degraded:
            bits = [arr["state"]]
            if arr["level"]:
                bits.append(arr["level"])
            if arr["expected"] is not None and arr["active"] is not None:
                bits.append(f"{arr['active']}/{arr['expected']} up [{arr['slots']}]")
            if arr["failed_members"]:
                bits.append(f"{arr['failed_members']} failed")
            if arr["progress"]:
                bits.append(arr["progress"])
            findings.append(
                Finding(
                    "sys.storage.md_degraded",
                    f"md:{name}",
                    DOMAIN,
                    "high",
                    "certain",
                    "Read from /proc/mdstat.",
                    f"Software RAID array {name} is degraded ({', '.join(bits)})",
                    "A degraded array has lost redundancy (or stopped). Inspect the array before "
                    "another disk fails.",
                    (Evidence("mdstat", "excerpt", "array", text=name, trust="external"),),
                    (
                        Action(
                            "mdadm_detail",
                            f"Inspect {name} details",
                            ("sudo", "mdadm", "--detail", f"/dev/{name}"),
                            "read_only",
                            needs_root=True,
                        ),
                    )
                    if re.fullmatch(r"md\d{1,4}", name)
                    else (),
                    (),
                    True,
                )
            )
    return findings, checks


def _judge_btrfs_health(snapshot: dict, mounts: list[dict]) -> tuple[list[Finding], list[Check]]:
    btrfs_mounts = [m for m in mounts if m["fstype"] == "btrfs"]
    btrfs_map = snapshot.get("btrfs") if isinstance(snapshot.get("btrfs"), dict) else {}
    sysfs = snapshot.get("btrfs_sysfs") if isinstance(snapshot.get("btrfs_sysfs"), dict) else None
    if not btrfs_mounts and not btrfs_map and not sysfs:
        if snapshot["files"].get("mountinfo") is None:
            return [], [Check("sys.storage.btrfs", "failed", "unreadable")]
        return [], [Check("sys.storage.btrfs", "ran")]

    findings: list[Finding] = []
    checks: list[Check] = []
    degraded_mps: set[str] = set()
    checked_any = False

    for m in btrfs_mounts:
        if "degraded" in m["super_opts"]:
            degraded_mps.add(m["mountpoint"])
            checked_any = True

    cli_missing = False
    for mp, entry in sorted(btrfs_map.items()):
        if not isinstance(entry, dict):
            continue
        mp_clean = _one_line(mp, 120)
        u_src = entry.get("usage") if isinstance(entry.get("usage"), dict) else {}
        s_src = entry.get("device_stats") if isinstance(entry.get("device_stats"), dict) else {}
        if u_src.get("failure") == "missing_program" or s_src.get("failure") == "missing_program":
            cli_missing = True
        if not u_src.get("failure"):
            parsed = parse_btrfs_usage(u_src.get("stdout", ""))
            if parsed:
                checked_any = True
                if parsed["overall"].get("device_missing", 0) > 0:
                    degraded_mps.add(mp)
        if not s_src.get("failure"):
            stats = parse_btrfs_device_stats(s_src.get("stdout", ""))
            if stats:
                checked_any = True
                nonzero = {k: v for k, v in stats.items() if v > 0}
                if nonzero:
                    severe = (
                        nonzero.get("corruption_errs", 0) > 0
                        or nonzero.get("generation_errs", 0) > 0
                    )
                    summary = ", ".join(f"{k}={v}" for k, v in sorted(nonzero.items()))
                    findings.append(
                        Finding(
                            "sys.storage.btrfs_errors",
                            f"btrfs_err:{mp_clean}",
                            DOMAIN,
                            "high" if severe else "medium",
                            "certain",
                            "Read from btrfs device stats.",
                            f"btrfs on {mp_clean} recorded device errors ({summary})",
                            "Non-zero btrfs device error counters mean the filesystem saw I/O, "
                            "checksum corruption, or generation mismatches on its device.",
                            (
                                Evidence(
                                    "btrfs",
                                    "excerpt",
                                    "mountpoint",
                                    text=mp_clean,
                                    trust="external",
                                ),
                                *(
                                    Evidence("btrfs", "metric", k, v)
                                    for k, v in sorted(nonzero.items())
                                ),
                            ),
                            (
                                Action(
                                    "btrfs_stats",
                                    "See per-device btrfs error counters",
                                    ("btrfs", "device", "stats", mp_clean),
                                ),
                            )
                            if probe.valid_mountpoint(mp_clean)
                            else (),
                            (),
                            True,
                        )
                    )

    if sysfs:
        checked_any = True
        if int(sysfs.get("missing_devices") or 0) > 0 and not degraded_mps:
            degraded_mps.add("btrfs")
        sys_errs = {
            k: int(v)
            for k, v in (sysfs.get("errors") or {}).items()
            if isinstance(v, int) and v > 0
        }
        if sys_errs and not any(f.rule == "sys.storage.btrfs_errors" for f in findings):
            severe = (
                sys_errs.get("corruption_errs", 0) > 0 or sys_errs.get("generation_errs", 0) > 0
            )
            summary = ", ".join(f"{k}={v}" for k, v in sorted(sys_errs.items()))
            findings.append(
                Finding(
                    "sys.storage.btrfs_errors",
                    "btrfs_err:sysfs",
                    DOMAIN,
                    "high" if severe else "medium",
                    "certain",
                    "Read from /sys/fs/btrfs device error_stats.",
                    f"btrfs recorded device errors ({summary})",
                    "The kernel's btrfs error counters are non-zero, pointing to disk I/O or "
                    "checksum errors.",
                    tuple(
                        Evidence("btrfs_sysfs", "metric", k, v) for k, v in sorted(sys_errs.items())
                    ),
                )
            )

    for mp in sorted(degraded_mps):
        mp_clean = _one_line(mp, 120)
        title = (
            "A btrfs filesystem is degraded (missing device)"
            if mp_clean == "btrfs"
            else f"btrfs filesystem on {mp_clean} is degraded (missing device)"
        )
        findings.append(
            Finding(
                "sys.storage.btrfs_degraded",
                f"btrfs_degraded:{mp_clean}",
                DOMAIN,
                "high",
                "certain",
                "Read from mount options, btrfs filesystem usage, or /sys/fs/btrfs.",
                title,
                "A device belonging to this btrfs filesystem is missing. Back up important data "
                "and check which device dropped out before writing heavily.",
                (Evidence("btrfs", "excerpt", "mountpoint", text=mp_clean, trust="external"),),
                (
                    Action(
                        "btrfs_show",
                        "List btrfs filesystems and missing devices",
                        ("sudo", "btrfs", "filesystem", "show"),
                        "read_only",
                        needs_root=True,
                    ),
                ),
                (),
                True,
            )
        )

    if checked_any:
        checks.append(Check("sys.storage.btrfs", "ran"))
    elif cli_missing:
        checks.append(Check("sys.storage.btrfs", "unsupported", "missing_program"))
    else:
        checks.append(Check("sys.storage.btrfs", "failed", "unreadable"))
    return findings, checks


def _judge_fstab(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    src = snapshot["sources"]["findmnt_verify"]
    failure = src.get("failure") or ""
    stdout = src.get("stdout", "")
    exit_code = src.get("exit_code")
    if failure == "missing_program":
        return [], [Check("sys.storage.fstab", "unsupported", "missing_program")]
    if failure == "permission_denied":
        return [], [Check("sys.storage.fstab", "skipped", "permission_denied")]
    # findmnt --verify exits with 1 when /etc/fstab has errors or warnings, printing them to stdout.
    if failure and not (failure == "failed" and exit_code == 1 and stdout.strip()):
        return [], [Check("sys.storage.fstab", "failed", failure)]

    checks = [Check("sys.storage.fstab", "ran")]
    issues = parse_findmnt_verify(stdout)
    if not issues:
        return [], checks

    errors = [i for i in issues if i["level"] == "E"]
    warnings = [i for i in issues if i["level"] == "W"]
    lines = [
        f"[{i['level']}] {_scrub(i['target'], 80)}: {_scrub(i['message'], 160)}"
        if i["target"]
        else f"[{i['level']}] {_scrub(i['message'], 180)}"
        for i in issues[:8]
    ]
    required_err = any(
        "required" in i["message"].lower() or "parse error" in i["message"].lower() for i in errors
    )
    severity = "high" if required_err else ("medium" if errors else "low")
    return [
        Finding(
            "sys.storage.fstab_invalid",
            "fstab",
            DOMAIN,
            severity,
            "certain",
            "Checked by findmnt --verify.",
            f"/etc/fstab verification found {len(errors)} error{'' if len(errors) == 1 else 's'}"
            + (
                f" and {len(warnings)} warning{'' if len(warnings) == 1 else 's'}"
                if warnings
                else ""
            ),
            "\n".join(lines)
            + "\nA broken entry without 'nofail' in /etc/fstab can drop the machine into "
            "emergency mode on the next boot.",
            (
                Evidence("findmnt_verify", "metric", "errors", len(errors)),
                Evidence("findmnt_verify", "metric", "warnings", len(warnings)),
                *(
                    Evidence("findmnt_verify", "excerpt", "issue", text=line, trust="external")
                    for line in lines
                ),
            ),
            (
                Action(
                    "verify_fstab",
                    "See full /etc/fstab verification",
                    ("findmnt", "--verify", "--verbose"),
                ),
            ),
            (),
            True,
        )
    ], checks


def _judge_swap(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    swaps_text = snapshot["files"].get("swaps")
    if swaps_text is None:
        return [], [Check("sys.storage.swap", "failed", "unreadable")]
    checks = [Check("sys.storage.swap", "ran")]
    swaps = parse_swaps(swaps_text)
    meminfo = snapshot["files"].get("meminfo") or ""
    mem_total = _kib(meminfo, "MemTotal")
    mem_avail = _kib(meminfo, "MemAvailable")
    zram_list = [z for z in (snapshot.get("zram") or []) if isinstance(z, dict)]

    total_kib = sum(s["size_kib"] for s in swaps)
    used_kib = sum(s["used_kib"] for s in swaps)
    findings: list[Finding] = []

    zram_notes = []
    for z in zram_list:
        name = _one_line(str(z.get("name", "zram")), 24)
        algo = _one_line(str(z.get("algorithm", "")), 24)
        mm = parse_zram_mm_stat(str(z.get("mm_stat", "")))
        if mm:
            orig, compr, ram = mm["orig_data_size"], mm["compr_data_size"], mm["mem_used_total"]
            ratio = f"{orig / compr:.1f}:1" if compr > 0 else "idle"
            algo_s = f"{algo}, " if algo else ""
            zram_notes.append(f"{name} ({algo_s}{ratio}, {_fmt_bytes(ram)} RAM used)")
        else:
            zram_notes.append(f"{name} ({_fmt_bytes(int(z.get('disksize') or 0))})")

    if total_kib == 0:
        findings.append(
            Finding(
                "sys.storage.swap",
                "swap",
                DOMAIN,
                "low" if 0 < mem_total <= LOW_RAM_FOR_NO_SWAP_KIB else "info",
                "certain",
                "Read from /proc/swaps and /proc/meminfo.",
                "No swap is active",
                "Without swap or zram, any sudden memory spike goes straight to the OOM killer. "
                "On machines with 8 GiB of RAM or less, zram swap gives useful headroom."
                if 0 < mem_total <= LOW_RAM_FOR_NO_SWAP_KIB
                else "No swap partition, swap file, or zram swap is active.",
                (Evidence("swaps", "metric", "swap_total_kib", 0, "KiB"),),
            )
        )
        return findings, checks

    pct = round(used_kib * 100 / total_kib)
    ratio = used_kib / total_kib
    names = ", ".join(s["label"] for s in swaps)
    zram_detail = f" Zram: {'; '.join(zram_notes)}." if zram_notes else ""
    findings.append(
        Finding(
            "sys.storage.swap",
            "swap",
            DOMAIN,
            "info",
            "certain",
            "Read from /proc/swaps and /sys/block/zram*.",
            f"Swap: {_fmt_bytes(used_kib * 1024)} of {_fmt_bytes(total_kib * 1024)} used ({pct}%)",
            f"Active swap: {names}.{zram_detail}",
            (
                Evidence("swaps", "metric", "swap_used_kib", used_kib, "KiB"),
                Evidence("swaps", "metric", "swap_total_kib", total_kib, "KiB"),
                Evidence("swaps", "metric", "swap_pct", pct, "%"),
            ),
        )
    )
    if ratio >= SWAP_WARN_RATIO:
        low_ram = mem_total > 0 and (mem_avail / mem_total) < 0.10
        sev = "high" if ratio >= SWAP_CRIT_RATIO and low_ram else "medium"
        findings.append(
            Finding(
                "sys.storage.swap_high",
                "swap:high",
                DOMAIN,
                sev,
                "certain",
                "Read from /proc/swaps and /proc/meminfo.",
                f"Swap is {pct}% full ({_fmt_bytes((total_kib - used_kib) * 1024)} left)",
                "Heavy swap use slows everything down and leaves little cushion before the OOM "
                "killer steps in. Check what's using memory with `athena system bottlenecks`.",
                (Evidence("swaps", "metric", "swap_pct", pct, "%"),),
            )
        )
    return findings, checks


# ---- Main pure report entry point


def report(snapshot: dict, version: str = "") -> Report:
    """Judge a storage snapshot. Pure: reads nothing else, not even the clock."""
    mounts = parse_mountinfo(snapshot["files"].get("mountinfo") or "")
    findings: list[Finding] = []
    checks: list[Check] = []

    for sub in (
        _judge_filesystems(snapshot, mounts),
        _judge_disks(snapshot),
        _judge_readonly(snapshot, mounts),
        _judge_kernel_io(snapshot),
        _judge_mdraid(snapshot),
        _judge_btrfs_health(snapshot, mounts),
        _judge_fstab(snapshot),
        _judge_swap(snapshot),
    ):
        findings += sub[0]
        checks += sub[1]

    dk = snapshot["sources"]["disk_kinds"]
    ft = snapshot["sources"]["fstrim"]
    # systemctl is-enabled exits 1 for disabled/masked, so read its stdout unless missing.
    trim_findings, trim_check = check_trim(
        dk.get("stdout", "") if not dk.get("failure") else "",
        ft.get("stdout", ""),
        check_id="sys.storage.trim",
        rule_id="sys.storage.trim_off",
        disk_kinds_failure=dk.get("failure") or "",
        fstrim_failure=ft.get("failure") or "",
    )
    findings += trim_findings
    checks.append(trim_check)

    any_ran = any(c.status == "ran" for c in checks)
    all_unsupported = bool(checks) and all(c.status == "unsupported" for c in checks)
    errors: tuple[str, ...] = ()
    code = contract.EXIT_OK
    if not any_ran:
        errors = ("None of the storage checks could run on this machine.",)
        code = contract.EXIT_MISSING_CAPABILITY if all_unsupported else contract.EXIT_FAILED
        status = "error"
    elif any(c.status != "ran" for c in checks):
        status = "partial"
    else:
        status = "ok"

    sources = tuple(
        {
            "id": name,
            "argv": source.get("argv", []),
            "exit_code": source.get("exit_code"),
            "truncated": bool(source.get("truncated")),
        }
        for name, source in sorted(snapshot["sources"].items())
    )
    return Report(
        "system",
        "storage",
        status,
        snapshot["host"],
        sources,
        tuple(checks),
        tuple(findings),
        errors,
        version,
        str(snapshot.get("collected_at", "")),
        code,
    )
