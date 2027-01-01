"""Noticing that an agent is going round in circles, and telling it once.

An agent's own tools run `athena agent hook` before and after each command (a person adds that to
their settings, see `setup`). When a command has failed the same way before and nothing has changed
since, the agent is told. Nothing is ever blocked, changed or run.

What's kept is hashes, counts and times, in one small private file per project. The commands and
what they printed are never saved. Stdlib only, as it runs around every command.
"""

import fcntl
import hashlib
import json
import os
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from athena.core import board, git_sync, settings

MAX_EVENT, MAX_STATE, MAX_ROWS, MAX_CHANGED = 4 * 1024 * 1024, 512 * 1024, 300, 200
KEEP_SECONDS = 24 * 60 * 60
FAILURES, SAME_ANSWERS = 2, 3
# What differs between two runs of the same thing: times, addresses and temporary names.
_VARIES = re.compile(r"0x[0-9a-fA-F]+|/tmp/\S+|\d+(?:\.\d+)?\s*(?:ms|s|seconds?)\b|\b\d{5,}\b")
SETUP = {
    "hooks": {
        "PreToolUse": [{"matcher": "Bash"}],
        "PostToolUse": [{"matcher": "Bash"}],
        "PostToolUseFailure": [{"matcher": "Bash"}],
    }
}


def setup() -> str:
    """What a person adds to Claude Code's settings. Athena never edits that file."""
    hook = {"type": "command", "command": "athena agent hook", "timeout": 10}
    groups = {
        event: [{**group, "hooks": [hook]} for group in groups]
        for event, groups in SETUP["hooks"].items()
    }
    return json.dumps({"hooks": groups}, indent=2) + "\n"


def _hash(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()[:20]


def _file(project: Path) -> Path:
    return settings.state_dir() / "loops" / f"{_hash(str(project))}.json"


@contextmanager
def _state(project: Path) -> Iterator[dict]:
    """What's known about this project, saved when this ends. Agents running at once take turns."""
    path = _file(project)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "r+", encoding="utf-8") as opened:
        fcntl.flock(opened, fcntl.LOCK_EX)
        try:
            rows = json.loads(opened.read(MAX_STATE))
            rows = {str(key): dict(row) for key, row in rows.items()}
        except (ValueError, TypeError, AttributeError):
            rows = {}
        yield rows
        oldest = time.time() - KEEP_SECONDS
        kept = [(key, row) for key, row in rows.items() if row.get("ts", 0) > oldest]
        kept.sort(key=lambda pair: pair[1]["ts"])
        opened.seek(0)
        opened.truncate()
        opened.write(json.dumps(dict(kept[-MAX_ROWS:])))


def _tree(folder: Path) -> str:
    """What the files are like now: the commit, and the size and time of each changed file. In a
    worktree that's its own files, not the main folder's.

    Without Git it's empty, so nothing is ever claimed about whether files changed.
    """
    place = git_sync.said(folder, "rev-parse", "--show-toplevel", "HEAD")
    if place is None or "\n" not in place:
        return ""
    top, head = place.rsplit("\n", 1)
    # Without the lock, so it never gets in the way of the agents' own Git commands.
    status = git_sync.said(
        top, "--no-optional-locks", "status", "--porcelain", "-z", "--untracked-files=all"
    )
    if status is None:
        return ""
    rows = [row for row in status.split("\0") if row]
    if len(rows) > MAX_CHANGED:
        return ""
    seen = []
    for row in rows:
        try:
            # The first path after a strip has lost its leading space, so look for both.
            path = Path(top) / (row[3:] if row[2:3] == " " else row[2:])
            found = path.stat()
            seen.append(f"{row}:{found.st_size}:{found.st_mtime_ns}")
        except OSError:
            seen.append(row)
    return _hash(head, *seen)


def _said(event: dict) -> str:
    """What the command printed, without what varies from run to run."""
    answer = event.get("tool_response", event.get("error", ""))
    if isinstance(answer, dict):
        answer = f"{answer.get('stdout', '')}\n{answer.get('stderr', '')}"
    return _VARIES.sub("#", str(answer))


def notice(event: dict) -> str:
    """What to tell the agent about this event, which is nearly always nothing."""
    command = event.get("tool_input")
    command = str(command.get("command", "")) if isinstance(command, dict) else ""
    kind = str(event.get("hook_event_name", ""))
    if event.get("tool_name") != "Bash" or not command.strip():
        return ""
    folder = Path(str(event.get("cwd") or Path.cwd()))
    project = board.project(folder)
    who = _hash(str(event.get("session_id", "")), str(event.get("agent_id", "")))
    key = _hash(str(folder), command)
    if kind == "PreToolUse":
        return _before(project, folder, key, who)
    if kind in ("PostToolUse", "PostToolUseFailure"):
        return _after(project, folder, key, who, _hash(_said(event)), kind == "PostToolUseFailure")
    return ""


def _before(project: Path, folder: Path, key: str, who: str) -> str:
    if not _file(project).exists():
        return ""
    with _state(project) as rows:
        row = rows.get(key)
        if not row or not row.get("failed") or row["count"] < FAILURES:
            return ""
        tree = _tree(folder)
        if not tree or tree != row["tree"] or who in row.get("told", []):
            return ""
        row["told"] = [*row.get("told", []), who][-20:]
        mine = who in row["who"]
        count = row["count"]
    others = "" if mine else " for another agent"
    return (
        f"Athena: this exact command failed {count} times{others} with the same output, and no "
        "file Git sees here has changed since. Running it again will most likely fail the same "
        "way. Change something first, or try another way."
    )


def _after(project: Path, folder: Path, key: str, who: str, said: str, failed: bool) -> str:
    tree = _tree(folder)
    with _state(project) as rows:
        row = rows.get(key, {})
        same = row.get("said") == said and row.get("tree") == tree and row.get("failed") == failed
        count = row.get("count", 0) + 1 if same and tree else 1
        names = [*row.get("who", []), who] if same else [who]
        told = row.get("told", []) if same else []
        alone = names.count(who) if same else 1
        polling = not failed and alone >= SAME_ANSWERS and who not in told
        rows[key] = {
            "said": said,
            "tree": tree,
            "failed": failed,
            "count": count,
            "who": names[-20:],
            "told": [*told, who][-20:] if polling else told,
            "ts": int(time.time()),
        }
    if polling and tree:
        return (
            f"Athena: you've run this {alone} times and got the same answer, and no file here has "
            "changed. If you're waiting for something, do other work or say what you're waiting "
            "for, and don't keep asking."
        )
    return ""


def run(text: str) -> str:
    """The hook's answer to one event, as the agent's tools expect it. Empty says nothing.

    Whatever goes wrong here, the agent's command still runs as it would have.
    """
    try:
        event = json.loads(text)
        said = notice(event)
    except Exception:
        return ""
    if not said:
        return ""
    answer = {"hookEventName": event["hook_event_name"], "additionalContext": said}
    return json.dumps({"hookSpecificOutput": answer}) + "\n"
