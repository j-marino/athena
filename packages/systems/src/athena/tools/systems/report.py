"""Systems as a report a script or an AI can read.

An AI reading this can tutor someone, because the goal and the compiler's errors are all here.
Solutions only appear when asked for by name, through `athena systems solution`.
"""

import sys
from datetime import UTC, datetime

import athena
from athena.contract import EXIT_FAILED, EXIT_OK, Check, Evidence, Finding, Report
from athena.core import sandbox
from athena.core.sanitize import sanitize
from athena.tools.systems import checking, levels, progress, toolchain
from athena.tools.systems.levels import Level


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
        tool="systems",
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


def show(report: Report) -> None:
    """Stdout holds only the JSON, so it's still valid when something failed."""
    sys.stdout.write(report.to_json() + "\n")


def level_finding(level: Level, detail: str) -> Finding:
    solved = progress.is_solved(level.id)
    return Finding(
        rule=f"systems.{level.subject}.{level.name}",
        subject=level.id,
        domain="systems",
        severity="info",
        confidence="certain",
        confidence_basis="This is a level's own description.",
        title=sanitize(level.title),
        detail=sanitize(detail),
        evidence=(
            Evidence(source="progress", kind="metric", name="solved", value=str(solved)),
            Evidence(source="level", kind="metric", name="chapter", value=level.chapter),
        ),
    )


def listing(command: str, shown: list[Level]) -> Report:
    findings = tuple(level_finding(level, level.goal) for level in shown)
    checks = []
    for level in shown:
        if checking.why_not(level, levels.subject_of(level)):
            checks.append(Check(f"systems.{level.id}.can_play", "skipped", "missing_program"))
    return build(command, checks=tuple(checks), findings=findings)


def check_report(level: Level, result: checking.Result) -> Report:
    if result.cannot_run:
        return failure(f"check {level.id}", result.cannot_run, exit_code=5)
    finding = Finding(
        rule=f"systems.{level.subject}.{level.name}",
        subject=level.id,
        domain="systems",
        severity="info",
        confidence="certain",
        confidence_basis="This comes from building your code and running its tests.",
        title="Solved" if result.solved else "Not solved yet",
        detail=sanitize(result.text()),
        evidence=(
            Evidence(source="check", kind="metric", name="solved", value=str(result.solved)),
            *(
                Evidence(source="compiler", kind="excerpt", name="error", text=code)
                for code in result.error_codes
            ),
        ),
        contains_external_text=True,
    )
    return build(
        f"check {level.id}",
        findings=(finding,),
        exit_code=EXIT_OK if result.solved else EXIT_FAILED,
    )


def needs(command: str) -> Report:
    checks = []
    for subject in levels.subjects():
        chain = toolchain.find(subject)
        status = "ran" if chain.found else "skipped"
        checks.append(Check(f"systems.{subject.name}.toolchain", status, ""))
    return build(command, checks=tuple(checks))


def level_text(command: str, level: Level, text: str) -> Report:
    """One piece of a level's own text, like a hint or what it taught."""
    return build(command, findings=(level_finding(level, text),))


def error_note(command: str, code: str, note: dict, link: str) -> Report:
    finding = Finding(
        rule="systems.compiler_error",
        subject=code,
        domain="systems",
        severity="info",
        confidence="certain",
        confidence_basis="This is Athena's own note on this compiler error.",
        title=sanitize(f"{code}: {note['title']}"),
        detail=sanitize(f"{note['plain']}\n\nWhat to try: {note['try']}\n\nMore: {link}"),
    )
    return build(command, findings=(finding,))


def verified(command: str, results: dict[str, list[str]]) -> Report:
    """Each level's proof, and its problems, if any."""
    checks = tuple(
        Check(f"systems.{level_id}.proof", "ran" if not found else "failed", "")
        for level_id, found in results.items()
    )
    errors = tuple(
        sanitize(f"{level_id}: {problem}")
        for level_id, found in results.items()
        for problem in found
    )
    code = EXIT_FAILED if errors else EXIT_OK
    return build(command, "error" if errors else "ok", checks=checks, errors=errors, exit_code=code)
