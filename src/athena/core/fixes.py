"""Applying a fix Athena suggested, checking it worked, and undoing it.

Parts supply reports through the "fixes" provider. A fix is named by its finding, never by a
command: the checks run again, and the command comes from what they find now. So an agent, or text
from a file, can only choose among fixes that Athena would suggest anyway. `safety/apply.py` has
the list of commands that may run.

What was applied is kept in one private file, so it can be undone: the finding's rule, the command,
how to undo it, when, and who asked. Titles aren't kept, since they can hold names.
"""

import fcntl
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

from athena.contract import Action, Finding, Report
from athena.core import grants, parts, settings
from athena.safety import apply

KEPT, MOST_BYTES = 200, 512 * 1024
FIXED, STILL_THERE, CANT_TELL, FAILED = "fixed", "still there", "can't tell", "failed"


class FixError(ValueError):
    """Why nothing was applied, in words for whoever asked."""


@dataclass(frozen=True)
class Fix:
    finding: Finding
    action: Action
    part: str  # Which part found it, so only its checks run again afterwards.

    @property
    def small(self) -> bool:
        rule = apply.rule_for(self.action.argv)
        return bool(rule and rule.small and self.action.undo and apply.rule_for(self.action.undo))


_NUMBERED = re.compile(r"\d+\. ")
_ONLY_AFTER = {"start", "restart", "daemon-reload", "reset-failed"}


def a_step(finding: Finding, action: Action) -> bool:
    """Is it one step of several, so that it does nothing, or harm, on its own?

    Turning USBGuard on before writing its policy could block your keyboard. Restarting a service is
    no fix until its settings were edited, and an edit is yours to make.
    """
    if _NUMBERED.match(action.title):
        return True
    yours = any(a.effect != "read_only" and not apply.rule_for(a.argv) for a in finding.actions)
    return yours and bool(_ONLY_AFTER & set(action.argv))


@dataclass(frozen=True)
class Look:
    """What the checks say now."""

    reports: dict[str, Report]

    def fixes(self) -> list[Fix]:
        """Every fix that could be applied, in the reports' own order."""
        return [
            Fix(finding, action, part)
            for part, report in self.reports.items()
            for finding in report.ordered_findings()
            for action in finding.actions
            if action.effect != "read_only"
            and apply.rule_for(action.argv)
            and not a_step(finding, action)
        ]

    def by_hand(self) -> int:
        """How many problems have a change to make that Athena leaves to you."""
        ready = {fix.finding.id for fix in self.fixes()}
        return sum(
            any(action.effect != "read_only" for action in finding.actions)
            for report in self.reports.values()
            for finding in report.findings
            if finding.id not in ready
        )


def look(only: str = "") -> Look:
    found = {
        part: module.fix_report()
        for part, module in parts.providers_by_part("fixes")
        if only in ("", part)
    }
    return Look(found)


def choose(found: Look, name: str, action: str = "") -> Fix:
    """The one fix a name means: a finding's id, or its rule when only one finding has it."""
    fixes = [fix for fix in found.fixes() if name in (fix.finding.id, fix.finding.rule)]
    if not fixes:
        raise FixError(f"There's no fix for {name!r} now. See what there is: athena fix")
    if len({fix.finding.id for fix in fixes}) > 1:
        ids = ", ".join(dict.fromkeys(fix.finding.id for fix in fixes))
        raise FixError(f"Several things match {name!r}. Name one: {ids}")
    if action:
        fixes = [fix for fix in fixes if fix.action.id == action]
    if len(fixes) != 1:
        ids = ", ".join(dict.fromkeys(f.action.id for f in found.fixes() if f.finding.id == name))
        raise FixError(f"Say which with --action{': ' + ids if ids else ''}")
    return fixes[0]


def outcome(fix: Fix, before: Report, after: Report) -> str:
    """Did it work? Only "fixed" if every check that ran before ran again and it's gone."""
    if any(finding.id == fix.finding.id for finding in after.findings):
        return STILL_THERE
    ran = {check.id for check in after.checks if check.status == "ran"}
    lost = {check.id for check in before.checks if check.status == "ran"} - ran
    return CANT_TELL if lost or after.status == "error" else FIXED


# ---- What was applied


def _file() -> Path:
    return settings.state_dir() / "fixes.jsonl"


def history() -> list[dict]:
    """Every fix kept, oldest first. A line that can't be read is left out."""
    try:
        with _file().open("rb") as opened:
            lines = opened.read(MOST_BYTES).decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    rows = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and type(row.get("n")) is int:
            rows.append(row)
    return rows


def _record(**row) -> int:
    path = _file()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "r+", encoding="utf-8") as opened:
        fcntl.flock(opened, fcntl.LOCK_EX)
        rows = history()
        number = max((item["n"] for item in rows), default=0) + 1
        rows = [*rows, {"n": number, "at": int(time.time()), **row}][-KEPT:]
        opened.seek(0)
        opened.truncate()
        opened.write("".join(json.dumps(item) + "\n" for item in rows))
    return number


def _words(row: dict, key: str) -> tuple[str, ...]:
    value = row.get(key)
    good = isinstance(value, list) and all(isinstance(word, str) for word in value)
    return tuple(value) if good else ()


def to_undo(number: int = 0) -> dict:
    """The fix to undo: this one, or the last that can be."""
    rows = history()
    undone = {row.get("undoes") for row in rows}
    left = [
        row
        for row in rows
        if row["n"] not in undone and not row.get("undoes") and apply.rule_for(_words(row, "undo"))
    ]
    if number:
        left = [row for row in left if row["n"] == number]
    if not left:
        raise FixError("There's nothing to undo." if not number else f"{number} can't be undone.")
    return left[-1]


# ---- Applying. `person` is True only when one agreed at a terminal a moment ago.


def _allowed(small: bool, person: bool) -> None:
    if person:
        return
    if not small:
        raise FixError("Only a person at a terminal can apply this one. Ask them to run it.")
    try:
        grants.spend("fix")
    except grants.GrantError as exc:
        raise FixError(str(exc)) from exc


def put_right(fix: Fix, found: Look, who: str, person: bool) -> dict:
    """Apply it, look again, and keep a record. Returns what happened."""
    _allowed(fix.small, person)
    try:
        done = apply.run(fix.action.argv, person)
    except apply.NotAllowed as exc:
        raise FixError(str(exc)) from exc
    result = FAILED
    if done.exit_code == 0:
        result = outcome(fix, found.reports[fix.part], look(fix.part).reports[fix.part])
    number = _record(
        rule=fix.finding.rule,
        argv=list(fix.action.argv),
        undo=list(fix.action.undo),
        by=who,
        exit=done.exit_code,
        result=result,
    )
    return {"result": result, "number": number, "exit": done.exit_code, "said": done.said}


def undo(row: dict, who: str, person: bool) -> dict:
    command = _words(row, "undo")
    rule = apply.rule_for(command)
    _allowed(bool(rule and rule.small), person)
    try:
        done = apply.run(command, person)
    except apply.NotAllowed as exc:
        raise FixError(str(exc)) from exc
    result = "undone" if done.exit_code == 0 else FAILED
    kept = {"undoes": row["n"]} if done.exit_code == 0 else {}
    number = _record(
        rule=str(row.get("rule", "")),
        argv=list(command),
        undo=[],
        by=who,
        exit=done.exit_code,
        result=result,
        **kept,
    )
    return {"result": result, "number": number, "exit": done.exit_code, "said": done.said}
