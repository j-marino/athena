"""Public: what the internet sees of this connection. Judged here, looked up elsewhere.

Not built yet (phase R5, docs/recon-plan.md section 7). This module stays pure: the one network
request lives only in `tools/recon/public.py`, runs only when a person asks that time, and hands
its answer here to be judged. The public address is shown and dropped, never kept.
"""

from athena.contract import Check, Finding
from athena.domains.recon import section

NAME = "public"
TITLE = "Public"


def collect() -> dict:
    """Reads nothing and contacts nothing. The lookup is in `tools/recon/public.py`."""
    return {"built": False, "looked_up": False}


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    return [], [section.not_built(NAME, TITLE)]


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    return ["Not built yet", "Never looked up by itself"]
