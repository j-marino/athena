"""Warns about new attempts while it runs. It checks now and then, and only ever reads.

Nothing stays running unless you start this. It remembers what it's seen only in memory, so nothing
about your network or logins is kept, and it reports what changed since it started.
"""

from collections.abc import Callable, Iterator

from athena.contract import Finding
from athena.domains.system.overview import collect, rules

# What's worth interrupting you for. Other findings wait until you ask.
WATCHED = ("activity.", "ssh.logged_in_now", "ssh.your_keys", "net.wifi.", "ports.listening")
POLL_SECONDS = 30
_SECTIONS = ("activity", "ssh", "network", "ports")


def _state(snapshot: dict) -> dict[str, Finding]:
    """Findings by what they describe, with their titles, so that counts going up show as new."""
    report = rules.report(snapshot, _SECTIONS)
    return {
        f"{finding.id}\0{finding.title}": finding
        for finding in report.findings
        if finding.rule.startswith(WATCHED) and finding.rule != "activity.quiet"
    }


def changes(before: dict[str, Finding], snapshot: dict) -> tuple[list[Finding], dict]:
    """What's new in this snapshot, and the state to compare the next one with."""
    now = _state(snapshot)
    return [finding for key, finding in now.items() if key not in before], now


def watch(
    sleep: Callable[[float], None],
    read: Callable[[], dict] = collect.collect,
) -> Iterator[list[Finding]]:
    """Yield what's new after each check. It starts from now, so old entries aren't repeated."""
    state = _state(read())
    while True:
        sleep(POLL_SECONDS)
        new, state = changes(state, read())
        yield new
