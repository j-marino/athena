"""`athena agent crew`: who may start agents here, and starting them. Stdlib only."""

import argparse
import json
import os
import signal
import sys
import time

from athena.contract import agent, data_envelope
from athena.core import agent_output, board, crew

ACTIONS = ("status", "on", "off", "run")
ONLY_A_PERSON = "Only a person can turn this on, at a terminal. Ask them to run it."


def add_options(parser: argparse.ArgumentParser) -> None:
    usual = crew.Grant(0)
    parser.add_argument("action", nargs="?", choices=ACTIONS, default="status")
    parser.add_argument("tasks", nargs="*", help="With run, only these tasks, like t3.")
    parser.add_argument("--workers", type=int, default=usual.workers, help="How many at once.")
    parser.add_argument("--runs", type=int, default=usual.runs, help="How many in all.")
    parser.add_argument("--minutes", type=int, default=usual.minutes, help="The longest run.")
    parser.add_argument("--dollars", type=float, default=usual.dollars, help="The most per run.")
    parser.add_argument("--hours", type=int, default=24, help="How long it stays on.")
    parser.add_argument("--model", default=usual.model, help="Which Claude model.")
    parser.add_argument("--check", default="", help="What must pass before a task is done.")
    parser.add_argument("--allow", action="append", default=[], help="A command they may run.")


def _words(grant: crew.Grant) -> list[str]:
    left = max(0, grant.until - int(time.time()))
    return [
        f"{grant.workers} at once, {grant.used} of {grant.runs} runs used, on {grant.model}",
        f"each at most {grant.minutes} minutes and ${grant.dollars:g}, "
        f"so ${grant.runs * grant.dollars:g} in all. ${grant.spent:.2f} so far",
        f"commands: {', '.join([*crew.ALWAYS, *grant.allow])}",
        f"a task is done only if this passes: {grant.check}" if grant.check else "no check is set",
        f"ends in {left // 3600} h {left % 3600 // 60} min",
    ]


def _on(here: board.Board, options: argparse.Namespace) -> dict:
    grant = crew.Grant(
        int(time.time()) + options.hours * 3600,
        options.workers,
        options.runs,
        options.minutes,
        options.dollars,
        options.model,
        options.allow,
        check=options.check.strip(),
    )
    crew.checked(grant)
    if board.known_agent() or os.environ.get(crew.INSIDE) or not sys.stdin.isatty():
        raise crew.CrewError(ONLY_A_PERSON)
    print(f"Athena, and any agent that asks it, may start Claude agents in {here.project}:")
    print("".join(f"  {line}\n" for line in _words(grant)), end="")
    print("They can read and change files, and the commands above run as you, with your access.")
    print("On a subscription the dollars are an estimate, and count towards your usage limits.")
    if input("Type yes to agree: ").strip() != "yes":
        raise crew.CrewError("Nothing was changed.")
    crew.turn_on(here.project, grant)
    return {"crew": "on", "next": "athena agent crew run"}


def _stopped(_signal, _frame):
    raise KeyboardInterrupt


def _do(options: argparse.Namespace, fmt: str) -> dict:
    if options.action == "off":
        # Anyone may stop it, and it has to work when the board doesn't.
        return {"crew": "off", "was_on": crew.turn_off(board.project())}
    here = board.open_board()
    if options.action == "on":
        return _on(here, options)
    if options.action == "run":
        quiet = fmt != "text"
        # Closing the terminal or ending Athena stops its agents too.
        for number in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(number, _stopped)
        ran = crew.Crew(
            here, tuple(options.tasks), lambda line: None if quiet else print(line, flush=True)
        ).run()
        return {**ran, "next": "Read each branch, then merge what you want: git diff HEAD...BRANCH"}
    grant = crew.grant_for(here.project)
    if grant is None:
        return {"crew": "off", "next": "A person can run: athena agent crew on"}
    return {"crew": grant.over() or "on", "limits": _words(grant)}


def run(options: argparse.Namespace, fmt: str) -> int:
    try:
        data = _do(options, fmt)
    except (board.BoardError, OSError) as exc:
        if fmt == "json":
            print(
                json.dumps({"schema": "athena.report/1", "status": "error", "errors": [str(exc)]})
            )
        elif fmt == "agent":
            sys.stdout.write(agent_output.error("agent", "crew", str(exc)))
        else:
            print(agent.agent_clean(str(exc), 500), file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. No agent is still running.", file=sys.stderr)
        return 130
    if fmt == "json":
        print(json.dumps(data_envelope("agent", "crew", data), ensure_ascii=False, indent=2))
    elif fmt == "agent":
        sys.stdout.write(agent.format_data("agent", "crew", data))
    else:
        for key, value in data.items():
            if key == "runs":
                continue  # Each was said as it ended.
            if isinstance(value, dict):
                value = [f"{name}: {item}" for name, item in value.items()]
            shown = "\n  ".join(["", *value]) if isinstance(value, list) else value
            print(f"{key.replace('_', ' ')}: {shown}")
    return 0
