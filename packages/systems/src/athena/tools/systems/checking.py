"""Checks a level by what your code does: build it, run the tests, and read the results.

Nothing compares your code's text, so any correct solution passes. Everything here runs in the
sandbox, on a copy of your code. Only the checks a level lists are run, each from Athena's own
fixed commands in the language's `subject.toml`.
"""

import shutil
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from athena.core import sandbox
from athena.tools.systems import diagnostics, levels, toolchain, workspace
from athena.tools.systems.diagnostics import Compiled, TestRun
from athena.tools.systems.levels import FileText, Level, Step, Subject, parse_files
from athena.tools.systems.visuals import Visual, parse_trace
from athena.tools.systems.workspace import Place

_NO_NETWORK_SIGNS = ("failed to get", "no matching package", "--offline", "unable to update")
NO_NETWORK = (
    "The sandbox has no network, so a level can't download crates. These levels use only Rust's "
    "standard library. Remove what you added under [dependencies]."
)


@dataclass
class Outcome:
    """How one check went."""

    check: str
    passed: bool
    summary: str
    lines: list[str] = field(default_factory=list)
    compiled: Compiled | None = None
    tests: TestRun | None = None
    raw: str = ""


@dataclass
class Result:
    level_id: str
    solved: bool
    outcomes: list[Outcome] = field(default_factory=list)
    near_miss: str = ""
    cannot_run: str = ""

    @property
    def error_codes(self) -> list[str]:
        codes = []
        for outcome in self.outcomes:
            if outcome.compiled:
                codes += [item.code for item in outcome.compiled.errors if item.code]
        return codes

    def text(self) -> str:
        """Everything to show, as plain text. It's been cleaned, and has no markup."""
        if self.cannot_run:
            return self.cannot_run
        lines: list[str] = []
        for outcome in self.outcomes:
            mark = "ok" if outcome.passed else "not yet"
            lines.append(f"[{mark}] {outcome.summary}")
            if outcome.lines:
                lines += ["", *outcome.lines, ""]
        if self.near_miss:
            lines[0:0] = [self.near_miss, ""]
        if self.solved:
            lines += ["", "Solved. Press e, or run 'athena systems explain', for what it taught."]
        return "\n".join(lines).rstrip()


def can_build() -> bool:
    """Whether there's a sandbox and a compiler for each language."""
    return sandbox.available() and all(
        toolchain.find(subject).found for subject in levels.subjects()
    )


def why_not(level: Level, subject: Subject) -> str:
    """Why this level can't be checked here. Empty if it can."""
    if not sandbox.available():
        return (
            "Levels run in a sandbox, and bubblewrap isn't installed, so this can't run your code. "
            "You can still read levels and step through pictures. To install it: "
            "sudo dnf install bubblewrap"
        )
    missing = toolchain.missing_for(level, subject)
    if missing:
        how = "\n  ".join(toolchain.how_to_get(subject))
        return (
            f"This level needs {', '.join(missing)}, which isn't installed. Athena doesn't "
            f"install anything itself. To get it, copy one of these:\n  {how}"
        )
    return ""


def _no_network_note(output_lines: list[str]) -> list[str]:
    text = "\n".join(output_lines)
    return [NO_NETWORK, ""] if any(sign in text for sign in _NO_NETWORK_SIGNS) else []


class _Check:
    """One run of a level's checks, with a private folder for Athena's own files."""

    def __init__(
        self,
        level: Level,
        subject: Subject,
        place: Place | None,
        stop: threading.Event | None,
        overlays: Path,
    ) -> None:
        self.level = level
        self.subject = subject
        self.place = place
        self.stop = stop
        self.overlays = overlays
        self.hidden = workspace.write_overlay(overlays, "hidden", level.hidden)

    def _sync(self, layers: tuple[str, ...] = ()) -> str:
        done = workspace.sync(
            self.level,
            self.subject,
            place=self.place,
            stop=self.stop,
            overlays=self.overlays,
            layers=layers,
        )
        return "" if done.exit_code == 0 else done.output[-800:]

    def _step(self, name: str) -> tuple[Step, sandbox.RunResult]:
        step = self.subject.steps[name]
        done = workspace.run(
            self.level,
            self.subject,
            list(step.run),
            place=self.place,
            timeout=step.timeout,
            stop=self.stop,
            overlays=self.overlays,
            workdir=workspace.PROJECT_INSIDE,
        )
        return step, done

    def _compile(self) -> Outcome | None:
        """Build everything. Returns what went wrong, or nothing if it built."""
        step, done = self._step("build")
        if done.timed_out:
            return Outcome("tests", False, "Building took too long, so Athena stopped it.")
        found = _read_diagnostics(step, done.output)
        if done.exit_code == 0 and not found.errors:
            return None
        return _compile_failure(found, self.subject, done.output)

    def tests(self) -> Outcome:
        problem = self._sync((self.hidden,))
        if problem:
            return Outcome("tests", False, f"Your folder couldn't be copied: {problem}")
        failed = self._compile()
        if failed:
            return failed
        step, done = self._step("test")
        return _read_test_run(step, done)

    def lint(self) -> Outcome:
        problem = self._sync()
        if problem:
            return Outcome("lint", False, f"Your folder couldn't be copied: {problem}")
        step, done = self._step("lint")
        found = _read_diagnostics(step, done.output)
        if done.exit_code == 0 and not found.diagnostics:
            return Outcome("lint", True, "The linter has nothing to say.")
        lines = diagnostics.explain_all(
            found, self.subject.errors, self.subject.error_link, "warnings"
        )
        lines = lines or found.other[-30:]
        count = len(found.diagnostics) or 1
        return Outcome("lint", False, f"The linter found {count} thing(s) to fix.", lines, found)

    def format(self) -> Outcome:
        problem = self._sync()
        if problem:
            return Outcome("format", False, f"Your folder couldn't be copied: {problem}")
        _step, done = self._step("format")
        if done.exit_code == 0:
            return Outcome("format", True, "The formatting matches.")
        shown = diagnostics.clean(done.output).splitlines()[:40]
        return Outcome(
            "format",
            False,
            "The formatting doesn't match. 'cargo fmt' fixes it for you.",
            shown,
        )

    def catches(self, number: int, check: dict) -> Outcome:
        """Your tests have to fail on a version of the code with a bug put in."""
        files = parse_files(check["files"])
        layer = workspace.write_overlay(self.overlays, f"broken-{number}", files)
        problem = self._sync((layer,))
        if problem:
            return Outcome("catches", False, f"Your folder couldn't be copied: {problem}")
        failed = self._compile()
        if failed:
            failed.check = "catches"
            failed.summary = (
                "Your tests don't build against a version of the code with a bug put in. "
                "Use only its public functions. " + failed.summary
            )
            return failed
        _step, done = self._step("test")
        says = str(check["says"])
        if done.timed_out or done.exit_code is None:
            return Outcome("catches", False, f"Your tests didn't finish on: {says}")
        if done.exit_code != 0:
            return Outcome("catches", True, f"Your tests caught this bug: {says}")
        return Outcome("catches", False, f"Your tests still pass with this bug: {says}")


def _read_diagnostics(step: Step, output: str) -> Compiled:
    if step.diagnostics == "cargo-json":
        return diagnostics.parse_cargo_json(output)
    return diagnostics.parse_plain(output)


def _compile_failure(found: Compiled, subject: Subject, raw: str) -> Outcome:
    count = len(found.errors)
    if not found.errors:
        lines = _no_network_note(found.other) + found.other[-40:]
        return Outcome("tests", False, "It doesn't build yet.", lines, found, raw=raw)
    lines = diagnostics.explain_all(found, subject.errors, subject.error_link)
    summary = f"It doesn't build yet: {count} error{'' if count == 1 else 's'} from the compiler."
    return Outcome("tests", False, summary, lines, found, raw=raw)


def _read_test_run(step: Step, done: sandbox.RunResult) -> Outcome:
    if done.timed_out or done.exit_code is None:
        return Outcome(
            "tests",
            False,
            f"The tests didn't finish in {step.timeout} seconds, so Athena stopped them. "
            "Look for a loop that never ends, or threads waiting for each other.",
            raw=done.output,
        )
    if step.results != "libtest":
        if done.exit_code == 0:
            return Outcome("tests", True, "The tests pass.")
        lines = diagnostics.clean(done.output).splitlines()[-40:]
        return Outcome("tests", False, "The tests don't pass yet.", lines, raw=done.output)
    run = diagnostics.parse_libtest(done.output)
    if done.exit_code == 0:
        total = len(run.passed)
        return Outcome("tests", True, f"All {total} tests pass.", tests=run, raw=done.output)
    lines: list[str] = []
    if run.crash:
        lines += [f"The program crashed: {diagnostics.crash_text(run.crash)}", ""]
    for failure in run.failed[:6]:
        lines.append(f"  x {failure.readable}")
        for line in failure.message.splitlines()[:8]:
            lines.append(f"      {line}")
    if len(run.failed) > 6:
        lines.append(f"  and {len(run.failed) - 6} more")
    if not run.failed and not run.crash:
        lines += diagnostics.clean(done.output).splitlines()[-25:]
    summary = f"{len(run.passed)} tests pass, and {len(run.failed)} don't yet."
    if run.crash:
        summary = f"The tests crashed, after {len(run.passed)} had passed."
    return Outcome("tests", False, summary, lines, tests=run, raw=done.output)


def _near_miss(level: Level, outcomes: list[Outcome]) -> str:
    codes = {
        item.code
        for outcome in outcomes
        if outcome.compiled
        for item in [*outcome.compiled.errors, *outcome.compiled.warnings]
    }
    failing_tests = {
        failure.name.rsplit("::", 1)[-1]
        for outcome in outcomes
        if outcome.tests
        for failure in outcome.tests.failed
    }
    failing_checks = {outcome.check for outcome in outcomes if not outcome.passed}
    for item in level.feedback:
        if (
            item.get("error") in codes
            or item.get("test") in failing_tests
            or item.get("check") in failing_checks
        ):
            return str(item["says"])
    return ""


def check(
    level: Level,
    subject: Subject,
    place: Place | None = None,
    stop: threading.Event | None = None,
    on_step: Callable[[str], None] | None = None,
) -> Result:
    """Run every check a level lists, stopping at the first that fails."""
    why = why_not(level, subject)
    if why:
        return Result(level.id, False, cannot_run=why)
    workspace.start(level, subject, place)
    overlays = workspace.new_overlay_root()
    outcomes: list[Outcome] = []
    try:
        running = _Check(level, subject, place, stop, overlays)
        for number, item in enumerate(level.checks):
            kind = item["type"]
            if on_step:
                on_step(kind)
            if kind == "tests":
                outcome = running.tests()
            elif kind == "lint":
                outcome = running.lint()
            elif kind == "format":
                outcome = running.format()
            else:
                outcome = running.catches(number, item)
            outcomes.append(outcome)
            if not outcome.passed:
                break
    finally:
        shutil.rmtree(overlays, ignore_errors=True)
    solved = bool(outcomes) and all(outcome.passed for outcome in outcomes)
    return Result(level.id, solved, outcomes, "" if solved else _near_miss(level, outcomes))


def trace_steps(
    level: Level,
    subject: Subject,
    visual: Visual,
    place: Place | None = None,
    stop: threading.Event | None = None,
) -> tuple[tuple[dict, ...], str]:
    """Run a picture's small program in the sandbox. Returns its steps, or why there are none."""
    if not sandbox.available() or not toolchain.find(subject).found:
        return (), "This picture comes from running a real program, which needs the compiler."
    step = subject.steps.get("trace")
    if step is None:
        return (), "This language has no way to run a picture's program yet."
    workspace.start(level, subject, place)
    overlays = workspace.new_overlay_root()
    try:
        files = (*subject.template, FileText("src/main.rs", visual.program))
        layer = workspace.write_overlay(overlays, "trace", files)
        done = workspace.run(
            level,
            subject,
            [
                "bash",
                "-euc",
                'rm -rf /lab/trace; mkdir -p /lab/trace; cp -r "$1"/. /lab/trace/; cd /lab/trace; '
                'exec "${@:2}"',
                "athena-trace",
                layer,
                *step.run,
            ],
            place=place,
            timeout=step.timeout,
            stop=stop,
            overlays=overlays,
        )
    finally:
        shutil.rmtree(overlays, ignore_errors=True)
    steps = parse_trace(done.output)
    if done.exit_code != 0 or not steps:
        return (), "The picture's program didn't run: " + diagnostics.clean(done.output)[-600:]
    return steps, ""
