"""Reads a challenge's description: its flag format, and phrases that hint at a technique.

The description is the README or notes beside the files. Real CTFs put real hints there, like
"everyone uses the cat's name as their password".
"""

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from athena.core.findings import Finding
from athena.core.sanitize import sanitize

HINTS_FILE = Path(__file__).resolve().parent.parent.parent / "parts" / "ctf" / "brief_hints.json"
MAX_BYTES = 32 * 1024
_STATED_FORMAT = re.compile(
    r"(?i)flag(?:s)?\s*(?:format|looks? like|is|are|will be)?\s*[:=]?\s*[`'\"]?"
    r"([A-Za-z][A-Za-z0-9_]{1,15})\{"
)
_PREFIX = re.compile(r"\b([A-Za-z][A-Za-z0-9_]{1,15})\{")


@dataclass
class Brief:
    files: list[str] = field(default_factory=list)
    text: str = ""
    prefix: str = ""
    prefix_source: str = ""


def is_brief_file(path: Path) -> bool:
    name = path.name.casefold()
    return name.startswith(
        ("readme", "description", "challenge", "task", "brief")
    ) and path.suffix.casefold() in ("", ".txt", ".md")


def read(target: Path) -> Brief:
    """The description beside a file, or in a folder."""
    folder = target if target.is_dir() else target.parent
    brief = Brief()
    try:
        entries = sorted(folder.iterdir())
    except OSError:
        return brief
    texts = []
    for entry in entries:
        if not entry.is_file() or entry.is_symlink() or not is_brief_file(entry):
            continue
        try:
            text = entry.read_bytes()[:MAX_BYTES].decode("utf-8", "replace")
        except OSError:
            continue
        brief.files.append(entry.name)
        texts.append(text)
    brief.text = "\n".join(texts)
    stated = _STATED_FORMAT.search(brief.text)
    if stated:
        brief.prefix, brief.prefix_source = stated[1], "stated"
    else:
        counts = Counter(_PREFIX.findall(brief.text))
        if counts:
            brief.prefix, brief.prefix_source = counts.most_common(1)[0][0], "example"
    return brief


@cache
def _hints() -> list[dict]:
    try:
        data = json.loads(HINTS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    hints = []
    for item in data.get("hints", []):
        try:
            item["compiled"] = [re.compile(pattern, re.IGNORECASE) for pattern in item["patterns"]]
        except (KeyError, re.error):
            continue
        hints.append(item)
    return hints


def hint_topics(text: str) -> list[dict]:
    return [hint for hint in _hints() if any(pattern.search(text) for pattern in hint["compiled"])]


def findings(brief: Brief, prefix_given: str) -> list[Finding]:
    if not brief.files:
        return []
    source = ", ".join(brief.files)
    results = []
    if brief.prefix and not prefix_given:
        how = "it says so" if brief.prefix_source == "stated" else "its example flag uses it"
        results.append(
            Finding(
                "",
                "tip",
                "misc",
                f"Using the flag format {brief.prefix}{{...}} from {source}",
                f"The description gives the flag format ({how}), so Athena looks for flags that "
                f"start with {brief.prefix}{{. If that's wrong, change it: add --flag-prefix "
                "PREFIX on the command line, or set the flag prefix on this page in the TUI.",
            )
        )
    for hint in hint_topics(brief.text):
        match = next(
            pattern.search(brief.text) for pattern in hint["compiled"] if pattern.search(brief.text)
        )
        quote = _sentence(brief.text, match.start())
        results.append(
            Finding(
                "",
                "clue",
                hint["category"],
                hint["title"],
                f'From {source}: "{sanitize(quote)}"\n{hint["detail"]}',
                rule="ctf.brief.hint",
            )
        )
    return results


def _sentence(text: str, position: int) -> str:
    start = max(text.rfind(".", 0, position), text.rfind("\n", 0, position)) + 1
    end_candidates = [i for i in (text.find(".", position), text.find("\n", position)) if i != -1]
    end = min(end_candidates) + 1 if end_candidates else len(text)
    return " ".join(text[start:end].split())[:240]
