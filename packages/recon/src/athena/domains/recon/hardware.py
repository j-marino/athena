"""Hardware: USB devices and other ports, and how the machine treats a new one.

Not built yet (phase R1, docs/recon-plan.md section 3). The collector will read sysfs under
`SYS_ROOT` directly, plus the fixed probes for USBGuard, Thunderbolt, the desktop's automount
settings and the journal's USB lines. Tests point `sys_root` at `tests/recon/fixtures/sys`.

Text a device chose, like its product name, is untrusted: it goes through `sanitize` before
display, and never into a command.
"""

from pathlib import Path

from athena.contract import Check, Finding
from athena.domains.recon import section

NAME = "hardware"
TITLE = "Hardware"
SYS_ROOT = Path("/sys")


def collect(sys_root: Path = SYS_ROOT) -> dict:
    """Read what's attached. Until R1, nothing is read."""
    return {"built": False}


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    return [], [section.not_built(NAME, TITLE)]


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    return ["Not built yet", "USB devices and ports"]
