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


# Libraries that break when their own imports wait. httpcore 1.0 sets names on what it imports, so
# every web request would fail.
NEVER_LAZY = ("httpcore",)


def _may_wait(importer: str | None, _name: str, _wanted: object) -> bool:
    return (importer or "").partition(".")[0] not in NEVER_LAZY


def main() -> int | None:
    # From Python 3.15, modules load only when they're first used. Older ones load them as before.
    if lazy := getattr(sys, "set_lazy_imports", None):
        sys.set_lazy_imports_filter(_may_wait)
        lazy("all")
    arguments = sys.argv[1:]
    problem = root_guard.refusal(arguments)
    if problem:
        _refuse(problem, arguments)
        return 1
    if arguments[:1] == [root_guard.ALLOW_FLAG]:
        arguments = arguments[1:]
    if arguments in (["--help"], ["-h"]) and not sys.stdout.isatty():
        # The manual is about 15,000 tokens. Whatever reads a pipe gets an index instead.
        from athena.core import catalogue

        sys.stdout.write(catalogue.index())
        return 0
    if arguments[:1] == ["agent"]:
        from athena.core.agent_cli import run_agent

        return run_agent(arguments[1:])
    if arguments:
        from athena.core import parts

        for part in parts.installed().parts:
            fast = part.provides.get(f"fast_cli.{arguments[0]}", part.provides.get("fast_cli"))
            if arguments[0] in part.tools and fast:
                return importlib.import_module(fast).main(arguments[1:])
    from athena.cli import app

    return app()


if __name__ == "__main__":
    raise SystemExit(main())
