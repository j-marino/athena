"""A write-up of a challenge, in Markdown: the flag, how it was found, the commands, your notes,
and what you learned. Built from saved progress and the recipe history.
"""

from datetime import date
from pathlib import Path

import yaml

from athena.core import history, learning
from athena.core.findings import Finding
from athena.core.sanitize import sanitize
from athena.domains.ctf import next_steps, progress
from athena.domains.ctf.progress import Progress, ProgressError

MAX_STEPS = 12
MAX_DETAIL_LINES = 4


def tool_of(file: Path) -> str:
    """Which tool saved a progress file, read from its header."""
    try:
        text = file.read_text(encoding="utf-8")[: 64 * 1024]
        header = yaml.safe_load(text.split("\n---", 1)[0].removeprefix("---"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ProgressError(f"Couldn't read {file}: {exc}") from exc
    tool = header.get("tool") if isinstance(header, dict) else None
    if not isinstance(tool, str):
        raise ProgressError("That isn't an Athena progress file.")
    return tool


def from_file(file: Path) -> str:
    saved = progress.load(file, tool_of(file))
    return build(saved)


def build(saved: Progress) -> str:
    findings = [f for f in saved.findings if f.kind != "summary"]
    name = sanitize(Path(saved.path.rstrip("/")).name or "Challenge")
    lines = [f"# Write-up: {name}", "", f"*{saved.tool.upper()} challenge, {date.today()}.*", ""]
    flags = [f for f in findings if f.kind == "flag"]
    guide = next_steps.build(findings)
    if flags:
        lines += ["## Flag", ""]
        for flag in flags:
            lines.append(f"`{_inline(flag.title)}`")
        lines.append("")
    if guide:
        lines += ["## How it was solved", "", guide.detail, ""]
    steps = _steps(findings, saved.done)
    if steps:
        lines += ["## Steps", ""]
        for number, finding in enumerate(steps, 1):
            where = f" (`{_inline(finding.path)}`)" if finding.path else ""
            lines.append(f"{number}. **{_inline(finding.title)}**{where}")
            for detail in finding.detail.strip().splitlines()[:MAX_DETAIL_LINES]:
                if detail.strip():
                    lines.append(f"   {sanitize(detail)}")
            if finding.commands:
                lines += [
                    "",
                    "   ```sh",
                    *(
                        f"   {line}"
                        for c in finding.commands[:3]
                        for line in sanitize(c).splitlines()
                    ),
                    "   ```",
                ]
            lines.append("")
    ran = _recipes_that_ran(saved)
    if ran:
        lines += ["## Tools that ran", ""]
        for entry in ran:
            lines.append(
                f"- {_inline(entry.title)} on `{_inline(Path(entry.file).name)}` ({entry.status})"
            )
        lines.append("")
    if saved.notes.strip():
        lines += ["## Notes", "", saved.notes.strip(), ""]
    learned = _lessons(flags + steps)
    if learned:
        lines += ["## What I learned", ""]
        lines += [f"- {title}" for title in learned]
        lines.append("")
    lines.append("*Written with Athena. Check every step yourself before you rely on it.*")
    return "\n".join(lines).rstrip() + "\n"


def _steps(findings: list[Finding], done: set) -> list[Finding]:
    """The steps you marked done, or else the clues that mattered most."""
    marked = [f for f in findings if f.key in done and f.kind != "flag"]
    if marked:
        return marked[:MAX_STEPS]
    clues = [f for f in findings if f.kind == "clue"]
    return clues[:MAX_STEPS]


def _recipes_that_ran(saved: Progress) -> list[history.Entry]:
    root = Path(saved.path).expanduser()
    folder = root if root.is_dir() else root.parent
    entries = []
    for entry in history.load(saved.tool, 200):
        try:
            if Path(entry.file).is_relative_to(folder) and entry.status == "ok":
                entries.append(entry)
        except ValueError:
            continue
    unique = {(entry.recipe, entry.file): entry for entry in reversed(entries)}
    return list(unique.values())[:15]


def _lessons(findings: list[Finding]) -> list[str]:
    titles = []
    for finding in findings:
        lesson = learning.lesson_for(finding)
        if lesson and lesson[1] not in titles:
            titles.append(lesson[1])
    return titles


def _inline(text: str) -> str:
    return " ".join(sanitize(text).replace("`", "'").split())
