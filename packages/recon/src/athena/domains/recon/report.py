"""Joins the sections into one snapshot, and one report in the `athena.report/1` shape.

Collect, snapshot, judge, as in docs/plan.md 3.5: `collect` is the only function here that reads
the machine, and it does so only through each section's own `collect`. `judge` and `build` are
pure, so the same snapshot always gives the same report.
"""

import platform
from datetime import UTC, datetime

from athena import contract
from athena.contract import Check, Finding, Report
from athena.domains.recon import section
from athena.domains.recon.sections import DEFAULT, NOT_ON_PAGE, SECTIONS

SNAPSHOT_SCHEMA = "athena.recon-snapshot/0"
TOOL = "recon"


class BadSnapshot(ValueError):
    """A saved snapshot that isn't one of recon's."""


def collect(chosen: tuple[str, ...] = DEFAULT, options: dict[str, dict] | None = None) -> dict:
    """Read each chosen section. `options` passes keyword arguments to a section's collector."""
    options = options or {}
    return {
        "schema": SNAPSHOT_SCHEMA,
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        # Only what a report needs. No hostname, since a snapshot may be shared.
        "host": {"system": platform.system(), "kernel": platform.release()},
        "sections": {name: SECTIONS[name].collect(**options.get(name, {})) for name in chosen},
    }


def check_snapshot(data: object) -> dict:
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise BadSnapshot(f"it isn't a recon snapshot ({SNAPSHOT_SCHEMA})")
    if not isinstance(data.get("sections"), dict) or not isinstance(data.get("host"), dict):
        raise BadSnapshot("it has no sections")
    unknown = set(data["sections"]) - set(SECTIONS)
    if unknown:
        raise BadSnapshot(f"it has sections Athena doesn't know: {', '.join(sorted(unknown))}")
    return data


def judge(snapshot: dict) -> dict[str, tuple[list[Finding], list[Check]]]:
    """Each section's findings and checks, kept apart so its card and filter can use them."""
    return {
        name: SECTIONS[name].judge(data)
        for name, data in snapshot["sections"].items()
        if name in SECTIONS
    }


def cards(judged: dict[str, tuple[list[Finding], list[Check]]]) -> list[section.Card]:
    """Every section's card, in the page's order. A section not read says so on its card."""
    found = []
    for name, module in SECTIONS.items():
        if name in NOT_ON_PAGE:
            continue
        if name in judged:
            findings, checks = judged[name]
            found.append(section.card(name, module.TITLE, module.card(findings, checks), checks))
        else:
            found.append(section.Card(name, module.TITLE, ("Not looked at",), section.NOT_CHECKED))
    return found


def build(snapshot: dict, command: str = "all", version: str = "") -> Report:
    findings: list[Finding] = []
    checks: list[Check] = []
    for found, ran in judge(snapshot).values():
        findings += found
        checks += ran
    bad = any(check.status in ("failed", "skipped") for check in checks)
    return Report(
        TOOL,
        command,
        "partial" if bad else "ok",
        snapshot["host"],
        (),
        tuple(checks),
        tuple(findings),
        (),
        version,
        str(snapshot.get("collected_at", "")),
        contract.EXIT_OK,
    )
