"""What the package managers have in common. Each one has a module beside this one."""

from datetime import UTC, datetime

from athena.contract import Check, Finding

DOMAIN = "system"
STALE_DAYS = 7
MAX_LISTED = 8
_APT_IDS = {"debian", "ubuntu"}


def name_for(host: dict) -> str:
    """apt for Debian, Ubuntu and what's like them. Otherwise dnf."""
    ids = {str(host.get("os_id", "")), *str(host.get("os_like", "")).split()}
    return "apt" if ids & _APT_IDS else "dnf"


def as_source(result) -> dict:
    return {
        "argv": list(result.argv),
        "exit_code": result.exit_code,
        "failure": result.failure,
        "stdout": result.stdout,
        "truncated": result.truncated,
    }


def iso(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, UTC).isoformat(timespec="seconds")


def finding(rule, subject, severity, confidence, basis, title, detail, *actions, **extra):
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
        extra.get("lessons", ("packages",)),
        extra.get("external", True),
    )


def listed(names: list[str]) -> str:
    shown = ", ".join(names[:MAX_LISTED])
    return shown + (f", and {len(names) - MAX_LISTED} more" if len(names) > MAX_LISTED else "")


def age_days(snapshot: dict) -> int | None:
    try:
        then = datetime.fromisoformat(str(snapshot.get("cache_updated")))
        now = datetime.fromisoformat(str(snapshot.get("collected_at")))
    except ValueError:
        return None
    return max(0, (now - then).days)


def usable(source: dict | None, also: tuple[int, ...] = ()) -> bool:
    return bool(source) and (not source.get("failure") or source.get("exit_code") in also)


def not_read(check_id: str, source: dict | None) -> Check:
    failure = (source or {}).get("failure", "")
    if failure == "missing_program":
        return Check(check_id, "unsupported", "missing_program")
    if source is None:
        return Check(check_id, "skipped", "not_asked")
    return Check(check_id, "failed", failure or "unreadable")
