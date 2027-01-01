"""`athena lib` through argparse, for agents: no Typer, Rich or Textual."""

import argparse
import shlex
import sys
from pathlib import Path

from athena.core import agent_output
from athena.domains.library import format as entry_format
from athena.tools.lib import wire


class _Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="athena lib", description="Notes your agents keep across sessions.")
    commands = parser.add_subparsers(dest="command", required=True)
    made = {}
    for name, text in (
        ("preflight", "What to know before a task."),
        ("query", "Search the library."),
        ("show", "One entry in full."),
        ("handoff", "Leave the next session what it needs, or read what the last one left."),
        ("record", "Save a new, unverified entry."),
        ("verify", "Say an entry is right, after reading it."),
        ("demote", "Say an entry didn't hold up."),
        ("confirm", "An agent says notes it relied on held up."),
        ("trust", "Let a cloned project's library be read."),
        ("gc", "Archive unverified entries after 21 days."),
        ("sync", "Commit and exchange the personal library with Git."),
        ("status", "Counts, rejected files and hidden projects."),
    ):
        made[name] = command = commands.add_parser(name, help=text, description=text)
        command.add_argument("--json", action="store_true", help="Print the result as JSON.")
        command.add_argument("--format", choices=agent_output.FORMATS)
        command.add_argument("--detail", choices=("brief", "normal", "full"))
        command.add_argument("--max-bytes", type=int)
    for name in made.keys() - {"trust", "sync"}:
        made[name].add_argument("--repo", help="The project folder. Default: this one.")
    made["preflight"].add_argument("task", nargs="*")
    made["query"].add_argument("terms", nargs="+")
    for name in ("preflight", "query", "gc"):
        made[name].add_argument("--scope", choices=("personal", "project"))
    for name in ("preflight", "query"):
        made[name].add_argument("--limit", type=int)
    for name in ("show", "verify", "demote"):
        made[name].add_argument("entry_id")
    for name in ("verify", "demote"):
        made[name].add_argument("--sign", metavar="KEY", help="Also sign it with this SSH key.")
    made["demote"].add_argument("--reason", default="")
    made["confirm"].add_argument("entry_ids", nargs="+")
    made["confirm"].add_argument("--by", default="", help="Who says so.")
    made["confirm"].add_argument("--reason", default="", help="How it held up.")

    record = made["record"]
    record.add_argument("kind", choices=entry_format.KINDS)
    record.add_argument("title")
    for name in ("--summary", "--avoid", "--alternative", "--outcome", "--probe", "--by"):
        record.add_argument(name, default="")
    # Stored apart from the subcommand's own name.
    record.add_argument("--command", dest="command_line", action="append", default=[])
    for name in ("--tag", "--applies-to", "--anchor", "--related"):
        record.add_argument(name, action="append", default=[])
    record.add_argument("--body-file", help="More Markdown from this file, or - for input.")
    record.add_argument("--supersedes", metavar="ID")
    record.add_argument("--scope", choices=("personal", "project"), default="personal")
    record.add_argument("--external", action="store_true", help="Keep it outside the project.")
    record.add_argument("--force", action="store_true", help="Save even if nearly a duplicate.")

    made["handoff"].add_argument("title", nargs="?", default="", help="What was being done.")
    for name, text in (
        ("--next", "What to do next. Repeat for more, most important first."),
        ("--watch", "What could go wrong."),
        ("--read", "A file or an entry's id to read first."),
        ("--did", "What's finished."),
    ):
        made["handoff"].add_argument(name, action="append", default=[], help=text)
    made["handoff"].add_argument("--by", default="", help="Who wrote it.")

    made["trust"].add_argument("path", nargs="?")
    made["gc"].add_argument("--purge", action="store_true", help="Delete archived files.")
    made["sync"].add_argument("--remote", action="append", default=[], help="A Git address.")
    return parser


def read_body(source: str | None) -> str:
    if not source:
        return ""
    if source == "-":
        return sys.stdin.read(65537)
    with Path(source).open(encoding="utf-8") as opened:
        return opened.read(65537)


def arguments(command: str, options: dict) -> dict:
    """What the operation takes, from the options either parser collected."""
    keys = {
        "preflight": ("repo", "scope"),
        "query": ("repo", "scope"),
        "show": ("entry_id", "repo"),
        "verify": ("entry_id", "repo", "sign"),
        "demote": ("entry_id", "reason", "repo", "sign"),
        "confirm": ("entry_ids", "by", "reason", "repo"),
        "trust": ("path",),
        "gc": ("purge", "scope", "repo"),
        "status": ("repo",),
    }
    if command in keys:
        found = {key: options.get(key) for key in keys[command]}
        if command == "confirm":
            found["by"] = found.get("by") or ""
            found["reason"] = found.get("reason") or ""
        if command == "preflight":
            found["task"] = " ".join(options.get("task") or [])
        if command == "query":
            found["terms"] = " ".join(options["terms"])
        if command in ("preflight", "query") and options.get("limit") is not None:
            found["limit"] = options["limit"]
        return found
    if command == "handoff":
        points = {"did": "did", "then": "next", "watch": "watch", "read": "read"}
        found = {key: options.get(name) or [] for key, name in points.items()}
        about = {"title": options.get("title") or "", "created_by": options.get("by") or ""}
        return found | about | {"repo": options.get("repo")}
    if command == "sync":
        return {"remotes": options.get("remote") or []}
    plain = ("kind", "title", "summary", "avoid", "alternative", "outcome", "supersedes")
    found = {key: options.get(key) for key in (*plain, "scope", "external", "force", "repo")}
    return found | {
        "commands": options.get("command_line") or [],
        "tags": options.get("tag") or [],
        "applies_to": options.get("applies_to") or [],
        "anchors": options.get("anchor") or [],
        "related": options.get("related") or [],
        "probe_argv": shlex.split(options.get("probe") or ""),
        "created_by": options.get("by") or "",
        "body": read_body(options.get("body_file")),
    }


def run(command: str, options: dict, flags: list[str]) -> int:
    fmt_name, as_json = options.get("format"), bool(options.get("json"))
    try:
        wanted = arguments(command, options)
    except (OSError, ValueError) as exc:
        return wire.fail(command, str(exc), fmt_name, as_json)
    return wire.execute(
        command,
        wanted,
        fmt_name=fmt_name,
        as_json=as_json,
        detail=options.get("detail"),
        max_bytes=options.get("max_bytes"),
        flags=flags,
    )


def main(argv: list[str]) -> int:
    options = vars(_parser().parse_args(argv))
    return run(options.pop("command"), options, argv)
