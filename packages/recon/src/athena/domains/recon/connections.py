"""Connections: what this machine talks to, grouped by program, then owner.

Not built yet (phase R3, docs/recon-plan.md section 5). The collector will run `ss -H -tunae` and
`-tunap`, `ip -j` routes, links and neighbours, and `resolvectl status`, all through the probe's
fixed list. Shared parsers for `ss`, `nmcli -t` and `ip -j` are in `athena.core.parsing`.

Remote addresses are shown live and never kept. Owner names come from local data only.
"""

from athena.contract import Check, Finding
from athena.domains.recon import section

NAME = "connections"
TITLE = "Connections"


def collect() -> dict:
    """Read this machine's sockets, routes and DNS. Until R3, nothing is read."""
    return {"built": False}


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    return [], [section.not_built(NAME, TITLE)]


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    return ["Not built yet", "What this machine talks to"]
