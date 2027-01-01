"""Refresh `src/athena/data/commands.json`, the list `athena agent find` searches.

Names, help, arguments and formats come from the CLI. These are written in the file by hand, and
kept: `access` (who may run it: see core/catalogue.py), `words` to find it by, and, for a command an
agent can read, `baseline`, what it would have run without Athena, or `no_baseline`, why there's
nothing to compare with.

    uv run python scripts/catalogue.py [--check]
"""

import json
import sys

import typer.main

from athena.cli import build_app
from athena.core import catalogue
from athena.core.registry import discover


def fresh() -> dict[str, dict]:
    """Every command as the CLI has it now. Needs all parts installed."""
    found: dict[str, dict] = {}

    def walk(command, path: list[str]) -> None:
        below = getattr(command, "commands", {})
        if path and (not below or command.invoke_without_command):
            options = {name for p in command.params for name in p.opts}
            usage = [
                p.make_metavar(None).upper()
                for p in command.params
                if p.param_type_name != "option"
            ]
            formats = [f for f, o in (("agent", "--format"), ("json", "--json")) if o in options]
            text = " ".join((command.help or "").split("\n\n")[0].split())
            entry = {"help": text, "usage": " ".join(usage), "formats": formats}
            found[" ".join(path)] = {key: value for key, value in entry.items() if value != ""}
        for name, each in below.items():
            walk(each, [*path, name])

    walk(typer.main.get_command(build_app(discover())), [])
    return found


def merged(kept: dict[str, dict]) -> dict[str, dict]:
    made = ("help", "usage", "formats")
    by_hand = {n: {k: v for k, v in e.items() if k not in made} for n, e in kept.items()}
    return {name: {**entry, **by_hand.get(name, {})} for name, entry in sorted(fresh().items())}


def problems(entries: dict[str, dict]) -> list[str]:
    """What still has to be written by hand."""
    found = []
    for name, entry in entries.items():
        if entry.get("access") not in catalogue.ACCESS:
            found.append(f"{name}: access must be one of {', '.join(catalogue.ACCESS)}")
        if "agent" in entry["formats"] and not {"baseline", "no_baseline"} & set(entry):
            found.append(f"{name}: needs a baseline, or no_baseline and why")
    return found


def as_text(entries: dict[str, dict]) -> str:
    """One line for each command, so a change to one is a change to one line."""
    rows = [f"{json.dumps(n)}: {json.dumps(e, ensure_ascii=False)}" for n, e in entries.items()]
    return "{\n" + ",\n".join(rows) + "\n}\n"


def main() -> int:
    kept = json.loads(catalogue.FILE.read_text(encoding="utf-8")) if catalogue.FILE.exists() else {}
    entries = merged(kept)
    for problem in (missing := problems(entries)):
        print(problem, file=sys.stderr)
    if "--check" in sys.argv:
        return int(bool(missing) or entries != kept)
    catalogue.FILE.write_text(as_text(entries), encoding="utf-8")
    return int(bool(missing))


if __name__ == "__main__":
    raise SystemExit(main())
