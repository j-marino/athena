"""What every recon section shares: its shape, and the words for how much of it was checked.

A section module defines:

- `NAME`: a short id, like "hardware". It names the section in snapshots, checks and the CLI.
- `TITLE`: what a person sees, like "Hardware".
- `collect() -> dict`: reads the machine, through `athena.safety.probe` and file reads only. The
  result must be plain JSON data. Other people's identifiers are dropped here, before anything
  else sees them (docs/recon-plan.md, 9.3).
- `judge(data) -> (findings, checks)`: pure. Same data, same result, and no clock read.
- `card(findings, checks) -> list[str]`: pure. The few short lines on its TUI card.

Rule ids keep the plan's names, like `recon.usb.storage_and_keyboard` or `recon.wifi.twin`, so a
section can own several prefixes. Findings stay grouped by the section that judged them
(`report.judge`), so nothing needs to guess a section from a rule id.

`not_built` is what a section says until it exists, so nothing claims a check it didn't do.
"""

from dataclasses import dataclass

from athena.contract import Check, Finding

DOMAIN = "recon"
CHECKED = "checked"
PARTLY = "partly checked"
NOT_CHECKED = "couldn't check"


@dataclass(frozen=True)
class Card:
    """One card on the Recon page."""

    name: str
    title: str
    lines: tuple[str, ...]
    state: str  # CHECKED, PARTLY or NOT_CHECKED.


def check_id(name: str, part: str = "") -> str:
    return f"recon.{name}.{part}" if part else f"recon.{name}"


def not_built(name: str, title: str) -> Check:
    """A section that isn't built yet. It says so, and never that all is well."""
    return Check(
        check_id(name),
        "skipped",
        f"{title} isn't built yet, so Athena hasn't looked at it. This says nothing either way.",
    )


def state(checks: list[Check]) -> str:
    """How much of a section was checked, in the words its card shows."""
    ran = [check for check in checks if check.status == "ran"]
    if checks and len(ran) == len(checks):
        return CHECKED
    return PARTLY if ran else NOT_CHECKED


def card(name: str, title: str, lines: list[str], checks: list[Check]) -> Card:
    return Card(name, title, tuple(lines), state(checks))


def finding(rule, subject, severity, confidence, basis, title, detail, *actions, **extra):
    """A recon finding. Its detail says what Athena saw, what it means, and what to do."""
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
        extra.get("lessons", ()),
        extra.get("external", False),
    )
