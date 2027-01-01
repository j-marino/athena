"""Whether anyone has tried something against this machine, from what its logs recorded.

Only ever reads and warns. It never blocks an address or changes a rule by itself: a wrong block can
lock you out, and addresses in logs can be forged to make it block the wrong one.
"""

import ipaddress
import re
from collections import Counter

from athena.contract import Action, Check, Evidence, Finding
from athena.core import distro

DOMAIN = "system"
MANY_FAILURES = 20
FLOOD_FAILURES = 200
SCAN_PORTS = 10
LOG_READERS = ("wheel", "adm", "systemd-journal")
_FAILED = re.compile(
    r"(?:Failed \S+ for (?:invalid user )?(\S*) from|Invalid user (\S*) from) (\S+)"
)
_ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+)")
_KERNEL_DROP = re.compile(r"SRC=(\S+) .*?DPT=(\d+)")
DEFENCE = (
    "Athena doesn't block anything by itself, because a wrong block can lock you out. What helps "
    "most is turning off password logins once a key works, and fail2ban can block repeat guessers."
)


def _is_private(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.is_private or parsed.is_loopback or parsed.is_link_local


def can_read_logs(snapshot: dict) -> bool:
    """Your account only sees everyone's logs in these groups. Otherwise silence means nothing."""
    user = snapshot.get("user", "")
    group_text = snapshot["sources"]["group"]["stdout"]
    for line in group_text.splitlines():
        fields = line.split(":")
        if len(fields) >= 4 and fields[0] in LOG_READERS and user in fields[3].split(","):
            return True
    return False


def ssh_attempts(text: str) -> tuple[dict[str, int], set[str], list[tuple[str, str, str]]]:
    """Failures per address, the account names tried, and the logins that succeeded."""
    failures: dict[str, int] = {}
    names: set[str] = set()
    accepted = []
    for line in text.splitlines():
        match = _FAILED.search(line)
        if match:
            failures[match[3]] = failures.get(match[3], 0) + 1
            names.add(match[1] or match[2] or "")
            continue
        match = _ACCEPTED.search(line)
        if match:
            accepted.append((match[1], match[2], match[3]))
    return failures, names - {""}, accepted


def _finding(rule, subject, severity, confidence, basis, title, detail, *actions, **extra):
    return Finding(
        rule,
        subject,
        DOMAIN,
        severity,
        confidence,
        basis,
        title,
        detail,
        extra.get("evidence", ()),
        tuple(actions),
        ("attacks",),
        extra.get("external", True),
    )


def ssh_log(snapshot: dict) -> str:
    """The SSH server's log, whether its unit is called sshd or ssh.

    Where one name is an alias of the other, both return the same lines, so each is counted once.
    """
    first, second = (
        snapshot["sources"].get(name, {}).get("stdout", "").splitlines()
        for name in ("log_ssh", "log_ssh_deb")
    )
    extra = Counter(second) - Counter(first)
    for line in second:
        if extra[line] > 0:
            first.append(line)
            extra[line] -= 1
    return "\n".join(first)


def _log_failure(snapshot: dict, *names: str) -> str:
    """Why these logs can't say that nothing happened. Empty if they really were searched.

    With nothing to find, journalctl exits with 1 and prints nothing. It does just the same with no
    journal at all, so the journal's size has to show there was one to search.
    """
    sources = snapshot["sources"]
    for name in names:
        source = sources.get(name)
        if source is None or source["stdout"].strip():
            continue  # Older snapshots leave some out. What was found counts, whatever it exited.
        failure = source.get("failure", "")
        if failure and not (failure == "failed" and source.get("exit_code") == 1):
            return failure
        size = sources.get("journal_size", {"failure": "not_asked"})
        if size.get("failure") or not size["stdout"].strip():
            return size.get("failure") or "unreadable"
        if " 0B " in size["stdout"]:
            return "no_journal"
    return ""


def _fail2ban(host: dict) -> tuple[Action, ...]:
    """How to install it on the system the snapshot is from. Nothing if that's unknown."""
    found = distro.parse(f"ID={host.get('os_id', '')}\nID_LIKE={host.get('os_like', '')}")
    commands = {
        "dnf": ("dnf", "install", "remove"),
        "apt": ("apt", "install", "remove"),
        "pacman": ("pacman", "-S", "-R"),
        "zypper": ("zypper", "install", "remove"),
    }.get(found.manager)
    if not commands:
        return ()
    program, install, remove = commands
    return (
        Action(
            "install",
            "To block repeat guessers",
            ("sudo", program, install, "fail2ban"),
            "system_change",
            needs_root=True,
            needs_network=True,
            undo=("sudo", program, remove, "fail2ban"),
        ),
    )


def _ssh(snapshot: dict) -> list[Finding]:
    failures, names, accepted = ssh_attempts(ssh_log(snapshot))
    found = []
    total = sum(failures.values())
    basis = "Read from the SSH server's log for the last 7 days."
    if total:
        top = sorted(failures.items(), key=lambda item: (-item[1], item[0]))[:5]
        where = ", ".join(f"{address} ({count})" for address, count in top)
        outside = [address for address in failures if not _is_private(address)]
        severity = "low"
        if total >= FLOOD_FAILURES:
            severity = "high"
        elif total >= MANY_FAILURES or outside:
            severity = "medium"
        tried = ", ".join(sorted(names)[:8])
        found.append(
            _finding(
                "activity.ssh_failed",
                "ssh:failed",
                severity,
                "certain",
                basis,
                f"{total} failed SSH logins from {len(failures)} addresses",
                f"From: {where}. Names tried: {tried or 'unknown'}. A few could be you mistyping. "
                f"Many, or from outside your network, means someone is guessing. {DEFENCE}",
                *_fail2ban(snapshot.get("host", {})),
                evidence=(Evidence("log_ssh", "metric", "failed_logins", total),),
            )
        )
    for method, user, address in accepted:
        if address in failures:
            found.append(
                _finding(
                    "activity.ssh_broke_in",
                    f"ssh:after-failures:{address}:{user}",
                    "high",
                    "likely",
                    basis,
                    f"{user} logged in from {address}, after failed tries from there",
                    "It could be you, after mistyping a password. If it wasn't, someone may have "
                    "got in: disconnect from the network, then change that password. Recent logins "
                    "are listed by: last -a",
                )
            )
        elif method == "password" and not _is_private(address):
            found.append(
                _finding(
                    "activity.ssh_outside_password",
                    f"ssh:outside:{address}:{user}",
                    "medium",
                    "certain",
                    basis,
                    f"{user} logged in with a password from outside: {address}",
                    "If that wasn't you, change that password now.",
                )
            )
    return found


def _sudo(snapshot: dict) -> list[Finding]:
    text = snapshot["sources"]["log_sudo"]["stdout"]
    rows = [line for line in text.splitlines() if line.strip()]
    if not rows:
        return []
    refused = sum("NOT in sudoers" in line for line in rows)
    return [
        _finding(
            "activity.sudo_failed",
            "sudo:failed",
            "medium" if refused else "low",
            "certain",
            "Read from the log for the last 7 days.",
            f"{len(rows)} failed attempts to use sudo",
            "Usually a mistyped password. "
            + (
                f"{refused} came from an account that isn't allowed to use sudo, which is worth "
                "asking about."
                if refused
                else "If you didn't make them, a program or person may be trying to become root."
            ),
            external=False,
        )
    ]


def _blocked(snapshot: dict) -> tuple[list[Finding], Check]:
    """What the firewall turned away. It only knows if it's been told to log that."""
    logging = snapshot["sources"]["firewall_log"]["stdout"].strip()
    if logging in ("", "off"):
        reason = "firewall_not_logging" if logging == "off" else "unknown"
        return [], Check("activity.firewall_blocks", "skipped", reason)
    ports: dict[str, set[str]] = {}
    for line in snapshot["sources"]["log_firewall"]["stdout"].splitlines():
        match = _KERNEL_DROP.search(line)
        if match:
            ports.setdefault(match[1], set()).add(match[2])
    failure = _log_failure(snapshot, "log_firewall")
    check = Check("activity.firewall_blocks", "failed" if failure else "ran", failure)
    scanners = {address: found for address, found in ports.items() if len(found) >= SCAN_PORTS}
    if not scanners:
        return [], check
    names = ", ".join(
        f"{address} ({len(found)} ports)" for address, found in sorted(scanners.items())
    )
    return [
        _finding(
            "activity.port_scan",
            "firewall:scan",
            "medium",
            "likely",
            "Read from what the firewall logged for the last 7 days.",
            f"Something looks to have scanned your ports: {len(scanners)} addresses",
            f"{names}. Your firewall blocked these, so this is what it's for. Scans are common on "
            "public networks, and they may be the first step towards something else.",
        )
    ], check


def findings(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    if not can_read_logs(snapshot):
        return [], [Check("activity.logs", "skipped", "cannot_read_logs")]
    found = _ssh(snapshot) + _sudo(snapshot)
    failure = _log_failure(snapshot, "log_ssh", "log_ssh_deb", "log_sudo")
    checks = [Check("activity.logs", "failed" if failure else "ran", failure)]
    blocked, firewall_check = _blocked(snapshot)
    found += blocked
    checks.append(firewall_check)
    if not found and not failure:
        found.append(
            _finding(
                "activity.quiet",
                "activity",
                "info",
                "likely",
                "Read from the last 7 days of logs. Someone careful could have removed entries.",
                "No failed logins in the last 7 days",
                "The logs show nobody failing to log in over SSH or use sudo.",
                external=False,
            )
        )
    return found, checks
