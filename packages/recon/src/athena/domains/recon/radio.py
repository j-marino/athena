"""Radio: Wi-Fi and Bluetooth around you, from what the machine already heard.

Not built yet (phase R4, docs/recon-plan.md section 6). The collector will read NetworkManager's
existing list (`--rescan no`) and the saved connections' TYPE and AUTOCONNECT only, never their
names. It never rescans, never starts Bluetooth discovery, and never runs `bluetoothctl`.

Other people's network names and hardware addresses are dropped in `collect`, before a snapshot
exists, unless a person passed `--names` for that run.
"""

from athena.contract import Check, Finding
from athena.domains.recon import section

NAME = "radio"
TITLE = "Radio"


def collect(names: bool = False) -> dict:
    """Read what's around. Until R4, nothing is read."""
    return {"built": False}


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    return [], [section.not_built(NAME, TITLE)]


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    return ["Not built yet", "Wi-Fi and Bluetooth near you"]
