"""Games as a report a script or an AI can read. See docs/plan.md, section 7.6.

An AI reading this can tutor someone, because the goal, feedback and state are all here. It can't
play: playing needs a terminal and a person. Solutions only appear when asked for by name.
"""

import sys
from datetime import UTC, datetime

import athena
from athena.contract import (
    EXIT_FAILED,
    EXIT_MISSING_CAPABILITY,
    EXIT_OK,
    Check,
    Evidence,
    Finding,
    Report,
)
from athena.core import sandbox
from athena.core.sanitize import sanitize
from athena.tools.games import downloads, levels, netlab, progress
from athena.tools.games.levels import Level

NEEDS_PROGRAM = "missing_program"
NEEDS_NAMESPACES = "missing_namespaces"
NEEDS_SANDBOX = "missing_sandbox"
NEEDS_DOWNLOAD = "missing_download"


def build(
    command: str,
    status: str = "ok",
    *,
    checks: tuple[Check, ...] = (),
    findings: tuple[Finding, ...] = (),
    errors: tuple[str, ...] = (),
    exit_code: int = EXIT_OK,
) -> Report:
    return Report(
        tool="games",
        command=command,
        status=status,
        host={"sandbox": sandbox.available()},
        checks=checks,
        findings=findings,
        errors=errors,
        version=athena.__version__,
        collected_at=datetime.now(UTC).isoformat(timespec="seconds"),
        exit_code=exit_code,
    )


def failure(command: str, problem: str, exit_code: int = EXIT_FAILED) -> Report:
    return build(command, "error", errors=(sanitize(problem),), exit_code=exit_code)


def missing_capability(command: str, problem: str) -> Report:
    return failure(command, problem, EXIT_MISSING_CAPABILITY)


def show(report: Report) -> None:
    """Stdout holds only the JSON, so it's still valid when something failed."""
    sys.stdout.write(report.to_json() + "\n")


def level_finding(level: Level, detail: str, *, solved: bool | None = None) -> Finding:
    done = progress.load().get(level.id) if solved is None else solved
    return Finding(
        rule=f"games.{level.subject}.{level.name}",
        subject=level.id,
        domain="games",
        severity="info",
        confidence="certain",
        confidence_basis="This is a level's own description.",
        title=sanitize(level.title),
        detail=sanitize(detail),
        evidence=(
            Evidence(source="progress", kind="metric", name="solved", value=str(bool(done))),
        ),
        contains_external_text=level.yours,
    )


def needs_check(level: Level) -> Check | None:
    """Why a level can't be played on this system, if it can't."""
    check_id = f"games.{level.id}.can_play"
    if level.backend == "read":
        return None
    if not sandbox.available():
        return Check(check_id, "skipped", NEEDS_SANDBOX)
    if levels.missing_programs(level):
        return Check(check_id, "skipped", NEEDS_PROGRAM)
    if level.backend == "netlab" and not netlab.available():
        return Check(check_id, "skipped", NEEDS_NAMESPACES)
    wanted = downloads.FOR_BACKEND.get(level.backend)
    if wanted and not downloads.present(wanted):
        return Check(check_id, "skipped", NEEDS_DOWNLOAD)
    return None


def listing(command: str, shown: list[Level]) -> Report:
    findings = tuple(level_finding(level, level.goal) for level in shown)
    checks = tuple(check for check in map(needs_check, shown) if check is not None)
    return build(command, checks=checks, findings=findings)


def full_text(level: Level) -> str:
    return f"{level.goal}\n\n{level.brief.strip()}".strip()
