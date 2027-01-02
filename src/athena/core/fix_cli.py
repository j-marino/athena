"""`athena fix`: apply a fix Athena suggested, check it worked, and undo it."""

import json
import shlex
import sys
import time
from typing import Annotated

import typer

from athena.contract import agent, data_envelope
from athena.core import agent_output, board, fixes
from athena.core.agent_options import Format, FormatOption, JsonOption
from athena.core.sanitize import sanitize
from athena.safety import apply

EXAMPLES = """\
Examples:
athena fix                        what can be fixed from here, and the command each would run
athena fix improve.fstrim         see it, agree, apply it, and check it worked
athena fix undo                   undo the last one that can be undone
athena fix history                what was applied, by whom, and whether it worked

Nothing is applied until you type yes. sudo asks for your password each time. An agent can apply
only small fixes that need no root and can be undone, and only while you allow it:
athena agent allow fix --uses 3 --minutes 60"""


def _person() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty() and not board.known_agent()


def _agree(lines: list[str]) -> None:
    for line in lines:
        typer.echo(sanitize(line))
    if input("Type yes to apply it: ").strip() != "yes":
        raise fixes.FixError("Nothing was changed.")


def _list() -> dict:
    found = fixes.look()
    rows = [
        {
            "fix": fix.finding.id,
            "action": fix.action.id,
            "title": sanitize(fix.finding.title),
            "does": sanitize(fix.action.title),
            "command": shlex.join(fix.action.argv),
            "who": "an agent, if allowed" if fix.small else "a person",
        }
        for fix in found.fixes()
    ]
    missed = sum(
        check.status != "ran" for report in found.reports.values() for check in report.checks
    )
    return {"fixes": rows, "by_hand": found.by_hand(), "not_checked": missed}


def _apply(name: str, action: str) -> dict:
    found = fixes.look()
    fix = fixes.choose(found, name, action)
    person = _person()
    if person:
        undo = shlex.join(fix.action.undo) if fix.action.undo else "there's no exact undo"
        _agree(
            [
                fix.finding.title,
                f"  {fix.finding.detail}",
                f"Runs:    {shlex.join(fix.action.argv)}",
                f"To undo: {undo}",
            ]
        )
    return fixes.put_right(fix, found, board.caller(), person)


def _undo(number: str) -> dict:
    if number and not number.isdecimal():
        raise fixes.FixError("Name a fix by its number from: athena fix history")
    row = fixes.to_undo(int(number or 0))
    person = _person()
    if person:
        _agree([f"Undoes:  {shlex.join(row['argv'])}", f"Runs:    {shlex.join(row['undo'])}"])
    return fixes.undo(row, board.caller(), person)


def _history() -> dict:
    rows = [
        {
            "number": row["n"],
            "at": time.strftime("%Y-%m-%d %H:%M", time.localtime(row.get("at", 0))),
            "by": str(row.get("by", ""))[:60],
            "command": shlex.join(fixes._words(row, "argv")),
            "result": str(row.get("result", ""))[:40],
        }
        for row in fixes.history()
    ]
    return {"applied": rows}


def _text(data: dict) -> str:
    if "applied" in data:
        rows = [
            f"{r['number']:>3}  {r['at']}  {r['result']:<11}  {r['by']}: {r['command']}"
            for r in data["applied"]
        ]
        return "\n".join(rows) or "Nothing has been applied."
    if "fixes" in data:
        lines = []
        for row in data["fixes"]:
            lines += [row["title"], f"  {row['does']}: $ {row['command']}"]
            lines.append(f"  athena fix {row['fix']} --action {row['action']}   ({row['who']})")
        lines = lines or ["There's nothing here that Athena can fix for you."]
        if data["by_hand"]:
            lines.append(f"{data['by_hand']} more need changes you make yourself: athena overview")
        if data["not_checked"]:
            lines.append(f"{data['not_checked']} checks couldn't be made, so there may be others.")
        return "\n".join(lines)
    meaning = {
        fixes.FIXED: "Fixed. Athena looked again, and it's gone.",
        fixes.STILL_THERE: "The command worked, but Athena still sees the problem. It may need "
        "a restart or a moment.",
        fixes.CANT_TELL: "The command worked, but a check couldn't be repeated, so Athena can't "
        "say it's fixed.",
        fixes.FAILED: f"The command failed (exit {data['exit']}).",
        "undone": "Undone.",
    }
    return "\n".join(filter(None, [meaning[data["result"]], data["said"]]))


def fix(
    name: Annotated[
        str,
        typer.Argument(metavar="[FINDING]", help="What to fix, or undo, or history."),
    ] = "",
    number: Annotated[
        str, typer.Argument(metavar="[NUMBER]", help="With undo, which one. Default: the last.")
    ] = "",
    action: Annotated[
        str, typer.Option("--action", help="Which fix, when a problem has several.")
    ] = "",
    as_json: JsonOption = False,
    fmt: FormatOption = None,
) -> None:
    """Apply a fix Athena suggested, once you agree, then check it worked. Can undo most."""
    chosen = agent_output.resolve_format(fmt.value if fmt else None, as_json)
    try:
        if not name:
            data = _list()
        elif name == "history":
            data = _history()
        elif name == "undo":
            data = _undo(number)
        else:
            data = _apply(name, action)
    except (fixes.FixError, apply.NotAllowed, OSError) as exc:
        if chosen == Format.json:
            typer.echo(
                json.dumps({"schema": "athena.report/1", "status": "error", "errors": [str(exc)]})
            )
        elif chosen == Format.agent:
            sys.stdout.write(agent_output.error("fix", "", str(exc)))
        else:
            typer.echo(agent.agent_clean(str(exc), 800), err=True)
        raise typer.Exit(1) from exc
    except (EOFError, KeyboardInterrupt) as exc:
        typer.echo("\nStopped.", err=True)
        raise typer.Exit(130) from exc
    if chosen == Format.json:
        typer.echo(json.dumps(data_envelope("fix", name or "list", data), indent=2))
    elif chosen == Format.agent:
        sys.stdout.write(agent.format_data("fix", "list" if not name else "result", data))
    else:
        typer.echo(sanitize(_text(data)))
    if data.get("result") == fixes.FAILED:
        raise typer.Exit(1)
