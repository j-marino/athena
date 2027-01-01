"""Where the `athena` command starts. What agents call often runs without loading the full CLI.

`athena agent`, and any part's command that supplies its own `fast_cli`, load no Typer, Rich or
Textual. Everything else goes to `athena.cli`.
"""

import importlib
import json
import os
import sys

from athena.core import root_guard


def _refuse(problem: str, arguments: list[str]) -> None:
    wants_agent = (
        "--format=agent" in arguments
        or any(
            pair == ("--format", "agent") for pair in zip(arguments, arguments[1:], strict=False)
        )
        or os.environ.get("ATHENA_FORMAT") == "agent"
    )
    if wants_agent:
        sys.stdout.write(f"athena.agent/1 athena refused status=error\nerror: {problem}\n")
    elif "--json" in arguments:
        print(json.dumps({"schema": "athena.report/1", "status": "error", "errors": [problem]}))
    else:
        print(problem, file=sys.stderr)


def main() -> int | None:
    arguments = sys.argv[1:]
    problem = root_guard.refusal(arguments)
    if problem:
        _refuse(problem, arguments)
        return 1
    if arguments[:1] == [root_guard.ALLOW_FLAG]:
        arguments = arguments[1:]
    if arguments[:1] == ["agent"]:
        from athena.core.agent_cli import run_agent

        return run_agent(arguments[1:])
    if arguments:
        from athena.core import parts

        for part in parts.installed().parts:
            if arguments[0] in part.tools and "fast_cli" in part.provides:
                return importlib.import_module(part.provides["fast_cli"]).main(arguments[1:])
    from athena.cli import app

    return app()


if __name__ == "__main__":
    raise SystemExit(main())
