"""Printing what `athena lib` found, for a person, a program or an agent. Stdlib only.

Anything nobody has checked stays in the agent format's `data (untrusted):` table, without its
commands. Playbook commands are always for a person to run.
"""

import json
import sqlite3
import sys

from athena.contract import agent, data_envelope
from athena.core import agent_output, board, git_sync
from athena.core.sanitize import sanitize
from athena.domains.library import format as fmt
from athena.domains.library import state, store
from athena.tools.lib import ops

_SECTIONS = (("Summary", "summary"), ("Avoid", "avoid"), ("Alternative", "use instead"))
_NOTE = "unverified: commands withheld until a person runs athena lib verify <ID>"

_READ_FIRST = (
    "Nobody has checked this. Read any commands above before you run: athena lib verify <ID>"
)


def _one_line(text: str, limit: int) -> str:
    return " ".join(agent.agent_clean(text, limit).split())


def _size(text: str) -> int:
    return len(text.encode("utf-8"))


def entry_label(item: state.Item) -> str:
    entry = item.entry
    return "dead_end" if entry.outcome == "dead_end" else entry.kind


def item_dict(item: state.Item, full: bool = False) -> dict:
    entry = item.entry
    data = {
        "id": entry.id,
        "kind": entry.kind,
        "scope": item.library.scope,
        "title": entry.title,
        "trust": item.standing,
        "confirmed_by": list(item.confirmers),
        "flags": item.flags,
        "outcome": entry.outcome,
        "tags": list(entry.tags),
        "applies_to": list(entry.applies_to),
    }
    for name, _ in _SECTIONS:
        data[name.lower()] = entry.prose(name)
    if not item.trusted:
        data["commands_withheld"] = bool(entry.commands() or entry.probe_argv)
    else:
        data["commands"] = entry.commands()
    if full:
        data |= {
            "anchors": list(entry.anchors),
            "created_at": entry.created_at,
            "created_by": entry.created_by,
        }
        if item.trusted:
            data |= {"body": entry.body, "probe_argv": list(entry.probe_argv)}
    return data


def _command_line(command: str) -> str:
    cleaned = _one_line(command, 400)
    if cleaned != " ".join(command.split()):
        return "  try: (withheld: unusual characters)"
    return f"  try [person]: {cleaned}"


def _fit(header: str, blocks: list, cap: int) -> str:
    """Whole blocks while they fit. Each is (lines, untrusted values); {} marks each value."""
    more = "more: +{} omitted (athena lib show <ID>, or --detail full)"
    room = cap - _size(header) - _size(more) - _size(_NOTE) - _size("data (untrusted):") - 8
    lines, table, dropped, unchecked = [], [], 0, False
    for block, values in blocks:
        refs = [f"{{d{len(table) + n + 1}}}" for n in range(len(values))]
        block = list(block)
        if values:
            block[0] = block[0].replace("{}", " ".join(refs))
        rows = [f"{ref}={value}" for ref, value in zip(refs, values, strict=True)]
        cost = sum(_size(line) + 1 for line in (*block, *rows))
        if dropped or cost > room:
            dropped += 1
            continue
        room -= cost
        lines += block
        table += rows
        unchecked = unchecked or bool(values)
    out = [header, *lines]
    if table:
        out += ["data (untrusted):", *table]
    if unchecked:
        out.append(_NOTE)
    if dropped:
        out.append(more.format(dropped))
    text = "\n".join(out) + "\n"
    return text.encode()[: max(cap, 0)].decode("utf-8", "ignore")


def _listing_block(item: state.Item, detail: str) -> tuple[list[str], list[str]]:
    entry = item.entry
    short = {"brief": 160, "normal": 400, "full": 2000}[detail]
    flags = f" ({', '.join(item.flags)})" if item.flags else ""
    if not item.trusted:
        said = entry.prose("Avoid") or entry.prose("Summary")
        value = _one_line(f"{entry.title} — {said}" if said else entry.title, short)
        return [f"[{item.standing} {entry_label(item)}] {entry.id}{flags} {{}}"], [value]
    lines = [f"[{entry_label(item)}] {entry.id} {_one_line(entry.title, 160)}{flags}"]
    avoid = entry.prose("Avoid")
    wanted = (("Avoid", "avoid"),) if avoid else (("Summary", "summary"),)
    if detail != "brief":
        wanted = _SECTIONS
    for name, label in wanted:
        if text := _one_line(entry.prose(name), short):
            lines.append(f"  {label}: {text}")
    commands = entry.commands()
    lines += [_command_line(command) for command in commands[: 2 if detail == "brief" else 20]]
    return lines, []


def _show_blocks(item: state.Item, links: list) -> list:
    entry = item.entry
    flags = ",".join(item.flags) or "none"
    trust_word = item.standing
    about = f"  scope={item.library.scope} trust={trust_word} flags={flags}"
    blocks = []
    if item.trusted:
        head = [f"[{entry_label(item)}] {entry.id} {_one_line(entry.title, 200)}", about]
        blocks.append((head, []))
        for name, label in _SECTIONS:
            if text := _one_line(entry.prose(name), 900):
                blocks.append(([f"  {label}: {text}"], []))
        for command in entry.commands():
            blocks.append(([_command_line(command)], []))
    else:
        title = _one_line(entry.title, 200)
        head = f"[{item.standing} {entry_label(item)}] {entry.id} {{}}"
        blocks.append(([head, about], [title]))
        for name, label in _SECTIONS:
            if text := _one_line(entry.prose(name), 900):
                blocks.append(([f"  {label}: {{}}"], [text]))
    related = [f"{rel} {dst}" for rel, dst in links if fmt.ID_PATTERN.fullmatch(dst)]
    if related:
        blocks.append(([f"  links: {', '.join(related)}"], []))
    return blocks


def _person_reading() -> bool:
    return sys.stdout.isatty() and not board.known_agent()


def entry_text(item: state.Item, links=(), person: bool = False) -> str:
    entry = item.entry
    trusted = "trusted" if item.trusted else "UNVERIFIED: nobody has checked this"
    lines = [
        f"{entry.id}  {entry.title}",
        f"{entry.kind}, {item.library.scope}, {trusted}",
    ]
    if item.flags:
        lines.append(f"flags: {', '.join(item.flags)}")
    if entry.tags:
        lines.append(f"tags: {', '.join(entry.tags)}")
    if (item.trusted or person) and entry.probe_argv:
        lines.append(f"probe: {' '.join(entry.probe_argv)}")
    if links:
        lines.append("links: " + ", ".join(f"{rel} {dst}" for rel, dst in links))
    if item.trusted:
        lines += ["", entry.body.strip()]
    elif person:
        lines += ["", entry.body.strip(), "", _READ_FIRST]
    else:
        # A person has to read the commands to verify them. For anyone else, commands, the probe
        # and the rest of the body stay withheld until a person verifies it.
        for name, _label in _SECTIONS:
            if text := entry.prose(name):
                lines += ["", f"## {name}", "", text]
        lines += ["", _NOTE]
    return sanitize("\n".join(lines)) + "\n"


def _listing_text(items: list, empty: str) -> str:
    if not items:
        return empty + "\n"
    lines = []
    for item in items:
        word = item.standing
        flags = f" ({', '.join(item.flags)})" if item.flags else ""
        lines.append(f"{item.entry.id}  [{word}] {entry_label(item)}: {item.entry.title}{flags}")
    return sanitize("\n".join(lines)) + "\n"


def _points(entry: fmt.Entry) -> list[tuple[str, str]]:
    return [
        (name.lower(), _one_line(line.removeprefix("- "), ops.MAX_POINT + 20))
        for name in ("Next", "Watch out", "Read first", "Done")
        for line in entry.section(name).splitlines()
        if line.strip()
    ]


def _since(since: dict) -> str:
    """What changed in the project after the handoff was written, as Git says now."""
    if not since:
        return "since then: not checked, as Git couldn't say"
    commits = since.get("commits")
    words = [f"{commits} new commits" if commits is not None else "its commit isn't here"]
    if since.get("same_branch") is False:
        words.append("on another branch")
    changed = since["changed"]
    left = "changed files not counted" if changed is None else f"{changed} files not committed"
    return f"since then: {', '.join(words)}. {left}"


def _handoff(args: dict, fmt_name: str) -> tuple[str, dict]:
    done = ops.handoff(**args)
    head = f"{agent.FORMAT} lib handoff status=ok"
    if "item" not in done:
        old = ", ".join(done["replaced"])
        line = f"left {done['id']}" + (f", in place of {old}" if old else "")
        line += "\nThe next session reads it with: athena lib handoff\n"
        return (f"{head}\n{line}" if fmt_name == "agent" else line), done
    item = done["item"]
    if item is None:
        none = "No handoff here.\n"
        return (f"{head} hits=0\n" if fmt_name == "agent" else none), {"handoff": None}
    entry, points = item.entry, _points(item.entry)
    age = int((fmt.now() - fmt.parse_time(entry.created_at)).total_seconds() // 3600)
    when = f"{age} h ago" if age < 48 else f"{age // 24} days ago"
    data = {
        "handoff": entry.id,
        "title": entry.title,
        "by": entry.created_by,
        "at": entry.created_at,
        "trusted": item.trusted,
        "points": [{"kind": kind, "text": text} for kind, text in points],
        "since": done["since"],
    }
    about = f"[{'' if item.trusted else 'unverified '}handoff] {entry.id}, {when}"
    rows = [f"{kind}: {text}" for kind, text in points]
    who, task = _one_line(entry.created_by, 40), _one_line(entry.title, 200)
    told = [f"from: {who}", f"task: {task}", *rows]
    if fmt_name == "agent":
        # It's another session's word, so it's all data, even what a person has checked.
        lines = [head, about, _since(done["since"]), "data (untrusted):", *(f"- {r}" for r in told)]
        return "\n".join(lines) + "\n", data
    return sanitize("\n".join([about, _since(done["since"]), *told])) + "\n", data


def _result(command: str, args: dict, fmt_name: str, detail: str, cap: int):
    """The text to print and the JSON data behind it."""
    header = f"{agent.FORMAT} lib {command} status=ok"
    if command in ("preflight", "query"):
        if command == "preflight":
            items = ops.preflight(**args)
            header = f"{agent.FORMAT} lib preflight hits={len(items)}"
        else:
            items = ops.query(**args)
            header += f" hits={len(items)}"
        data = {"hits": [item_dict(item) for item in items]}
        if fmt_name == "agent":
            if command == "preflight" and not items:
                return agent.format_preflight_empty(), data
            return _fit(header, [_listing_block(item, detail) for item in items], cap), data
        return _listing_text(items, "Nothing in the library matches."), data
    if command == "handoff":
        return _handoff(args, fmt_name)
    if command == "show":
        item, links = ops.show(**args)
        data = item_dict(item, full=True) | {"links": [list(link) for link in links]}
        if fmt_name == "agent":
            return _fit(header, _show_blocks(item, links), cap), data
        return entry_text(item, links, _person_reading()), data
    if command == "record":
        data = ops.record(**args)
        if data["merged"]:
            how = "you confirmed it" if data["confirmed"] else "not counted again"
            lines = [f"same as {data['id']}, already in the library: {how}"]
        else:
            lines = [f"recorded {data['id']} ({data['scope']}, unverified)"]
        if data["related_suggestions"]:
            lines.append(f"related? {' '.join(data['related_suggestions'])}")
        if data["supersede_waits_for_verify"]:
            lines.append("the old entry stays until a person verifies this one")
    elif command == "verify":
        done = ops.verify(**args)
        item, probed = done.pop("item"), done["probe"]
        data = done | {"id": item.entry.id, "sha256": item.sha}
        lines = [f"verified {item.entry.id}" + (" and signed it" if done["signed"] else "")]
        if probed:
            outcome = f"exit {probed['exit_code']}" if probed["ran"] else probed["reason"]
            lines.append(f"probe: {'ran, ' if probed['ran'] else 'not run, '}{outcome}")
        if done["superseded"]:
            lines.append(f"superseded {' '.join(done['superseded'])}")
        if fmt_name == "text":
            return entry_text(item) + "\n" + sanitize("\n".join(lines)) + "\n", data
    elif command == "confirm":
        data = ops.confirm(**args)
        lines = [f"confirmed {' '.join(data['confirmed'])}" if data["confirmed"] else "nothing"]
        lines += [f"skipped {row['id']}: {row['why']}" for row in data["skipped"]]
    elif command == "demote":
        data = ops.demote(**args)
        lines = [f"demoted {data['id']} ({data['demotes']} so far)"]
    elif command == "trust":
        data = ops.trust_project(**args)
        lines = [
            f"trusted {data['project']}: {data['entries']} entries, each unverified until checked"
        ]
    else:
        data = getattr(ops, command)(**args)
        if fmt_name == "agent":
            return agent.format_data("lib", command, data, detail=detail, max_bytes=cap), data
        return sanitize(json.dumps(data, indent=2, ensure_ascii=False)) + "\n", data
    body = "\n".join(_one_line(line, 600) for line in lines) + "\n"
    return (f"{header}\n{body}" if fmt_name == "agent" else body), data


def execute(
    command: str,
    args: dict,
    *,
    fmt_name: str | None = None,
    as_json: bool = False,
    detail: str | None = None,
    max_bytes: int | None = None,
    flags: list[str] | None = None,
) -> int:
    """Run one command and print the answer. Returns the exit code."""
    try:
        chosen = agent_output.resolve_format(fmt_name, as_json)
        detail = detail or ("normal" if command == "show" else "brief")
        if detail not in agent.DETAIL_CAPS:
            raise ops.LibError("--detail is brief, normal or full.")
        cap = max_bytes or agent.DETAIL_CAPS[detail]
        text, data = _result(command, args, chosen, detail, cap)
    except (
        ops.LibError,
        store.Rejected,
        fmt.BadEntry,
        git_sync.UnsafeRemote,
        OSError,
        ValueError,
        sqlite3.Error,
    ) as exc:
        return fail(command, str(exc), fmt_name, as_json)
    if chosen == "json":
        text = json.dumps(data_envelope("lib", command, data), ensure_ascii=False) + "\n"
    elif chosen == "agent":
        agent_output.log_agent_event(f"lib {command}", flags or [], _size(text))
    sys.stdout.write(text)
    failed = command == "sync" and any(r["status"] != "synced" for r in data["remotes"])
    return 1 if failed else 0


def fail(command: str, message: str, fmt_name: str | None, as_json: bool) -> int:
    try:
        chosen = agent_output.resolve_format(fmt_name, as_json)
    except ValueError:
        chosen = "text"
    if chosen == "json":
        print(json.dumps({"schema": "athena.report/1", "status": "error", "errors": [message]}))
    elif chosen == "agent":
        sys.stdout.write(agent_output.error("lib", command, message))
    else:
        print(agent.agent_clean(message, 600), file=sys.stderr)
    return 1
