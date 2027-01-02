"""`athena agent allow`: what agents may do for a while. Stdlib only."""

import argparse
import json
import sys

from athena.contract import agent, data_envelope
from athena.core import agent_output, board, grants
from athena.safety import probe

ACTIONS = ("status", *grants.KINDS, "off")
ONLY_A_PERSON = "Only a person can allow this, at a terminal. Ask them to run it."


def add_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", nargs="?", choices=ACTIONS, default="status")
    parser.add_argument("target", nargs="?", default="", help="With scan or deep-scan, the range.")
    parser.add_argument("--uses", type=int, default=3, help="How many times. At most 20.")
    parser.add_argument("--minutes", type=int, default=60, help="For how long. At most 1440.")


def _do(options: argparse.Namespace) -> dict:
    if options.action == "off":
        return {"allowed": "nothing", "taken_back": grants.end()}
    if options.action != "status":
        name = grants.checked(options.action, options.target)
        grants.limits(options.uses, options.minutes)
        if board.known_agent() or not sys.stdin.isatty():
            raise grants.GrantError(ONLY_A_PERSON)
        print(f"Any agent on this account may {grants.KINDS[options.action]}:")
        print(f"  {name}, at most {options.uses} times in the next {options.minutes} minutes.")
        print("Take it back at any time with: athena agent allow off")
        if refused := probe.person_refused("sudo password to allow it: "):
            raise grants.GrantError(f"{refused} Nothing was changed.")
        grants.give(options.action, options.target, options.uses, options.minutes)
    found = [
        f"{name}: {uses} more, for {seconds // 60 + 1} min"
        for name, (uses, seconds) in grants.active().items()
    ]
    return {"allowed": found or "nothing"}


def run(options: argparse.Namespace, fmt: str) -> int:
    try:
        data = _do(options)
    except (grants.GrantError, OSError) as exc:
        if fmt == "json":
            print(
                json.dumps({"schema": "athena.report/1", "status": "error", "errors": [str(exc)]})
            )
        elif fmt == "agent":
            sys.stdout.write(agent_output.error("agent", "allow", str(exc)))
        else:
            print(agent.agent_clean(str(exc), 500), file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nNothing was changed.", file=sys.stderr)
        return 130
    if fmt == "json":
        print(json.dumps(data_envelope("agent", "allow", data), ensure_ascii=False, indent=2))
    elif fmt == "agent":
        sys.stdout.write(agent.format_data("agent", "allow", data))
    else:
        for key, value in data.items():
            shown = "\n  ".join(["", *value]) if isinstance(value, list) else value
            print(f"{key.replace('_', ' ')}: {shown}")
    return 0
