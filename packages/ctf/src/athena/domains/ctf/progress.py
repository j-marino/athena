"""Saving and loading analysis progress as Markdown you can read, edit and keep.

The header holds the data that gets loaded back. Below it is a readable report, then your notes.
Files can be shared or edited, so everything loaded is treated as untrusted text.
"""

import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import yaml

from athena.core import settings
from athena.core.findings import KIND_ORDER, Finding, valid_rule
from athena.core.sanitize import sanitize

FORMAT_VERSION = 1
MAX_FILE_BYTES = 16 * 1024 * 1024
NOTES_HEADING = "## Notes"
_DOCUMENT = re.compile(r"\A---\n(.*?)\n---[ \t]*(?:\n(.*))?\Z", re.DOTALL)


class ProgressError(Exception):
    """The progress file can't be saved or loaded."""


@dataclass
class Progress:
    tool: str
    path: str = ""
    flag_prefix: str = ""
    findings: list[Finding] = field(default_factory=list)
    done: set[tuple[str, str, str]] = field(default_factory=set)
    notes: str = ""


def default_progress_file(tool: str, path: str) -> Path:
    name = Path(path.strip().rstrip("/")).name or "challenge"
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.") or "challenge"
    return settings.data_dir() / tool / f"{slug}.md"


def render(progress: Progress) -> str:
    header = {
        "athena_progress": FORMAT_VERSION,
        "tool": progress.tool,
        "path": progress.path,
        "flag_prefix": progress.flag_prefix,
        "saved": datetime.now().isoformat(timespec="seconds"),
        "findings": [
            {
                "path": finding.path,
                "kind": finding.kind,
                "category": finding.category,
                "title": finding.title,
                "detail": finding.detail,
                "commands": list(finding.commands),
                "done": finding.key in progress.done,
                **({"rule": finding.rule} if finding.rule else {}),
            }
            for finding in sorted(_kept(progress), key=lambda item: item.order)
        ],
    }
    front = yaml.safe_dump(header, sort_keys=False, allow_unicode=True).strip()
    return (
        f"---\n{front}\n---\n\n{_report(progress)}\n\n{NOTES_HEADING}\n\n{progress.notes.strip()}\n"
    )


def _report(progress: Progress) -> str:
    title = sanitize(Path(progress.path.rstrip("/")).name or progress.path or "Challenge")
    lines = [
        f"# {progress.tool.upper()} progress: {title}",
        "",
        "Only the notes below are loaded back. To change findings, run the analysis again.",
        "These are suggestions, and can include false positives or errors.",
    ]
    sections = (
        ("flag", "Possible flags"),
        ("clue", "Clues"),
        ("output", "Recipes run"),
        ("tip", "Things to try"),
    )
    ordered = sorted(_kept(progress), key=lambda item: item.order)
    for kind, heading in sections:
        items = [finding for finding in ordered if finding.kind == kind]
        if items:
            lines += ["", f"## {heading}", ""]
            lines += [_report_line(finding, progress.done) for finding in items]
    return "\n".join(lines)


# The 'Next steps' guide is rebuilt from the findings, so it isn't saved.
GUIDE_TITLE = "Next steps"


def _kept(progress: Progress) -> list[Finding]:
    return [f for f in progress.findings if not (f.kind == "summary" and f.title == GUIDE_TITLE)]


def _report_line(finding: Finding, done: set) -> str:
    mark = "x" if finding.key in done else " "
    where = f" ({_one_line(finding.path)})" if finding.path else ""
    lines = [f"- [{mark}] {_one_line(finding.title)}{where}"]
    lines += [f"  - `{_one_line(command)}`" for command in finding.commands]
    return "\n".join(lines)


def _one_line(text: str) -> str:
    return " ".join(sanitize(text).split())


def save(progress: Progress, file: Path) -> None:
    """Write privately and atomically, so a crash can't leave a half-written file."""
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        handle, temp = tempfile.mkstemp(dir=file.parent, prefix=".tmp-", text=True)
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as output:
                output.write(render(progress))
            os.replace(temp, file)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise ProgressError(f"Couldn't save the progress file: {exc}") from exc


def load(file: Path, tool: str) -> Progress:
    try:
        if file.stat().st_size > MAX_FILE_BYTES:
            raise ProgressError("That file is too large to be a progress file.")
        text = file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ProgressError(f"Couldn't read the progress file: {exc}") from exc
    return parse(text, tool)


def parse(text: str, tool: str) -> Progress:
    match = _DOCUMENT.match(text.replace("\r\n", "\n"))
    if not match:
        raise ProgressError("That isn't an Athena progress file.")
    try:
        data = yaml.safe_load(match[1])
    except yaml.YAMLError as exc:
        raise ProgressError(f"The progress file's header is damaged: {exc}") from exc
    if not isinstance(data, dict) or data.get("athena_progress") != FORMAT_VERSION:
        raise ProgressError("That isn't an Athena progress file.")
    if data.get("tool") != tool:
        raise ProgressError(f"That file was saved by the {_text(data.get('tool'))} tool.")
    findings_data = data.get("findings") or []
    if not isinstance(findings_data, list):
        raise ProgressError("The progress file's findings are damaged.")
    progress = Progress(tool, _text(data.get("path")), _text(data.get("flag_prefix")))
    for item in findings_data:
        finding = _finding(item)
        if finding is None:
            continue
        progress.findings.append(finding)
        if item.get("done") is True:
            progress.done.add(finding.key)
    progress.notes = _notes(match[2] or "")
    return progress


def _text(value: object) -> str:
    return sanitize(value) if isinstance(value, str) else ""


def _finding(item: object) -> Finding | None:
    if not isinstance(item, dict) or item.get("kind") not in KIND_ORDER:
        return None
    commands = item.get("commands") or []
    if not isinstance(commands, list):
        commands = []
    return Finding(
        _text(item.get("path")),
        item["kind"],
        _text(item.get("category")),
        _text(item.get("title")),
        _text(item.get("detail")),
        tuple(sanitize(command) for command in commands if isinstance(command, str)),
        # Older files have no rule, and a damaged one is dropped. The title is used instead.
        rule=item["rule"] if valid_rule(item.get("rule")) else "",
    )


def _notes(body: str) -> str:
    # Taken from the last heading, in case the report above happens to contain the same text.
    position = body.rfind(f"{NOTES_HEADING}\n")
    if position == -1:
        return ""
    return sanitize(body[position + len(NOTES_HEADING) + 1 :]).strip()
