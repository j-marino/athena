"""The options report commands share, and what they do: reading a snapshot and printing a report.

Kept apart from `agent_output`, which the fast launcher loads without Typer.
"""

import inspect
import io
import json
import sys
from collections.abc import Callable, Iterable
from contextlib import redirect_stdout
from dataclasses import dataclass
from enum import StrEnum
from functools import wraps
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
from rich.console import Console
from rich.text import Text

from athena import contract
from athena.contract import Report
from athena.core import agent_output
from athena.core.sanitize import sanitize


class Format(StrEnum):
    text = "text"
    json = "json"
    agent = "agent"


class Detail(StrEnum):
    brief = "brief"
    normal = "normal"
    full = "full"


JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
FormatOption = Annotated[
    Format | None,
    typer.Option("--format", help="text, json, or agent: short lines for an AI agent."),
]
# Every shared option: its type and default, by the name of the `Options` field it fills.
SHARED: dict[str, tuple[Any, Any]] = {
    "as_json": (JsonOption, False),
    "stable": (
        Annotated[
            bool,
            typer.Option("--stable", help="With --json, leave out what differs between runs."),
        ],
        False,
    ),
    "save_snapshot": (
        Annotated[
            Path | None,
            typer.Option("--save-snapshot", help="Save what was read to this file."),
        ],
        None,
    ),
    "from_snapshot": (
        Annotated[
            Path | None,
            typer.Option("--from-snapshot", help="Use a saved snapshot, reading nothing."),
        ],
        None,
    ),
    "details": (
        Annotated[bool, typer.Option("--details", help="Every explanation and command.")],
        False,
    ),
    "brief": (
        Annotated[
            bool,
            typer.Option(
                "--brief",
                help="Only what needs attention. What couldn't be checked still shows.",
            ),
        ],
        False,
    ),
    "fmt": (FormatOption, None),
    "detail": (
        Annotated[Detail, typer.Option("--detail", help="With --format agent, how much to say.")],
        Detail.normal,
    ),
    "max_bytes": (
        Annotated[
            int | None,
            typer.Option(
                "--max-bytes", min=200, help="With --format agent, the most it may print."
            ),
        ],
        None,
    ),
    "finding": (
        Annotated[
            str | None,
            typer.Option("--finding", help="With --format agent, everything about one finding ID."),
        ],
        None,
    ),
}
_ALWAYS = ("as_json", "fmt", "detail", "max_bytes", "finding")
_err = Console(stderr=True)

# The option names that may be logged. Anything else on the command line is left out.
_LOGGED = {
    "--brief",
    "--deep",
    "--detail",
    "--details",
    "--finding",
    "--format",
    "--from-snapshot",
    "--json",
    "--max-bytes",
    "--no-recipes",
    "--recursive",
    "--save",
    "--save-snapshot",
    "--stable",
    "--window",
}


def flags() -> list[str]:
    return [name for name in (a.split("=", 1)[0] for a in sys.argv[1:]) if name in _LOGGED]


def fail(
    tool: str,
    command: str,
    message: str,
    chosen: str = "text",
    code: int = contract.EXIT_FAILED,
    cause: BaseException | None = None,
) -> NoReturn:
    """Say what went wrong in the format that was asked for, and stop."""
    if chosen == "agent":
        typer.echo(agent_output.error(tool, command, message), nl=False)
    elif chosen == "json":
        typer.echo(json.dumps({"schema": contract.SCHEMA, "status": "error", "errors": [message]}))
    else:
        _err.print(Text(sanitize(message), style="red"))
    raise typer.Exit(code) from cause


@dataclass(frozen=True)
class Options:
    """What a person chose for the shared options."""

    as_json: bool = False
    stable: bool = False
    save_snapshot: Path | None = None
    from_snapshot: Path | None = None
    details: bool = False
    brief: bool = False
    fmt: str | None = None
    detail: str = "normal"
    max_bytes: int | None = None
    finding: str | None = None

    @property
    def chosen(self) -> str:
        return agent_output.resolve_format(self.fmt, self.as_json)

    def snapshot(
        self, tool: str, command: str, check: Callable[[dict], dict], collect: Callable[[], dict]
    ) -> dict:
        """What `collect` reads now, or a saved snapshot. Saves it too, if that was asked for."""
        try:
            if self.from_snapshot:
                text = self.from_snapshot.expanduser().read_text(encoding="utf-8")
                found = check(json.loads(text))
            else:
                found = collect()
        # A snapshot that doesn't fit is a ValueError in every domain.
        except (OSError, ValueError) as exc:
            fail(tool, command, f"Couldn't read the snapshot: {exc}", self.chosen, cause=exc)
        if self.save_snapshot:
            # It can hold private things, like log lines, so only you can read the file.
            path = self.save_snapshot.expanduser()
            path.touch(mode=0o600, exist_ok=True)
            path.write_text(json.dumps(found, indent=1), encoding="utf-8")
        return found

    def show(self, report: Report, as_text: Callable[[], Iterable], console: Console) -> None:
        """Print the report as it was asked for. `as_text` is only called for text."""
        if self.chosen == "agent":
            text = agent_output.emit_report(
                report,
                fmt="agent",
                detail=str(self.detail),
                max_bytes=self.max_bytes,
                finding_id=self.finding,
                flags=flags(),
            )
            typer.echo(text, nl=False)
        elif self.chosen == "json":
            typer.echo(report.to_json(self.stable))
        else:
            for part in as_text():
                console.print(part)

    def show_findings(
        self, tool: str, findings: list, console: Console, empty: str = "", details: bool = False
    ) -> None:
        """Print what reading files found, as it was asked for."""
        from athena.core import report

        if self.chosen == "agent":
            text = agent_output.emit_findings(
                tool,
                "analyze",
                [report.contract_finding(item, tool) for item in findings],
                detail=str(self.detail),
                max_bytes=self.max_bytes,
                finding_id=self.finding,
                flags=flags(),
            )
            typer.echo(text, nl=False)
        elif self.chosen == "json":
            report.print_json(console, findings, tool, "analyze")
        else:
            report.print_findings(console, findings, *filter(None, [empty]), details=details)


def _with_agent_format(command: Callable, tool: str, name: str) -> Callable:
    """The same command with --format and --detail, made from what it prints for --json."""
    shape = inspect.signature(command, eval_str=True)
    extra = [
        inspect.Parameter(key, inspect.Parameter.KEYWORD_ONLY, default=default, annotation=kind)
        for key, (kind, default) in SHARED.items()
        if key in ("fmt", "detail")
    ]

    @wraps(command)
    def run(*args, fmt=None, detail=Detail.normal, **given):
        chosen = agent_output.resolve_format(fmt, given["as_json"])
        nested = any(getattr(value, "invoked_subcommand", None) for value in given.values())
        if chosen != "agent" or nested:
            return command(*args, **{**given, "as_json": chosen == "json"})
        said, code = io.StringIO(), 0
        try:
            with redirect_stdout(said):
                command(*args, **{**given, "as_json": True})
        except typer.Exit as exc:
            code = exc.exit_code
        text = agent_output.emit_json(
            tool, name, said.getvalue(), detail=str(detail), flags=flags()
        )
        typer.echo(text, nl=False)
        raise typer.Exit(code)

    parameters = [*shape.parameters.values(), *extra]
    run.__signature__ = shape.replace(parameters=parameters)
    run.__annotations__ = {item.name: item.annotation for item in parameters}
    return run


def add_agent_format(app: typer.Typer, path: tuple[str, ...] = ()) -> None:
    """Give every command that has only --json the agent format too."""

    def convert(info, where: tuple[str, ...]) -> None:
        names = inspect.signature(info.callback).parameters if info and info.callback else {}
        if "as_json" in names and "fmt" not in names:
            info.callback = _with_agent_format(info.callback, where[0], " ".join(where[1:]))

    if path:
        convert(app.registered_callback, path)
    for command in app.registered_commands:
        own = command.name or command.callback.__name__.replace("_", "-")
        convert(command, (*path, own))
    for group in app.registered_groups:
        add_agent_format(group.typer_instance, (*path, group.name) if group.name else path)


def shared_options(*names: str, **defaults: Any) -> Callable:
    """Give a command --json and the agent options, plus the named ones, all in `options`."""
    wanted = [name for name in SHARED if name in _ALWAYS or name in names]

    def decorate(command: Callable) -> Callable:
        shape = inspect.signature(command, eval_str=True)
        parameters = [item for item in shape.parameters.values() if item.name != "options"]
        for name in wanted:
            kind, default = SHARED[name]
            parameters.append(
                inspect.Parameter(
                    name,
                    inspect.Parameter.KEYWORD_ONLY,
                    default=defaults.get(name, default),
                    annotation=kind,
                )
            )

        @wraps(command)
        def run(*args, **given):
            chosen = {name: given.pop(name) for name in wanted if name in given}
            return command(*args, **given, options=Options(**{**defaults, **chosen}))

        run.__signature__ = shape.replace(parameters=parameters)
        run.__annotations__ = {item.name: item.annotation for item in parameters}
        return run

    return decorate
