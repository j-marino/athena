"""Linking what Athena finds on your machine to something you can practise.

A part lists which findings its exercises help with in a `practice.json`. So this never needs to
know about games, and if no part offers practice, it simply stays quiet. It only suggests: nothing
starts by itself.
"""

import json
from dataclasses import replace

from athena.contract import Report
from athena.core import parts

MAX_SHOWN = 3
_WORTH_PRACTISING = ("high", "medium", "low")


def _links() -> list[dict]:
    found = []
    for file in parts.data_files("practice.json"):
        try:
            found += json.loads(file.read_text(encoding="utf-8")).get("links", [])
        except (OSError, ValueError):
            continue
    return found


def suggestions(report: Report, limit: int = MAX_SHOWN) -> tuple[dict, ...]:
    """Levels that teach the fix for what this report found, worst first, skipping solved ones."""
    provider = parts.provider("practice")
    if provider is None:
        return ()
    links = _links()
    chosen: dict[str, dict] = {}
    used: set[int] = set()
    for finding in report.ordered_findings():
        if finding.severity not in _WORTH_PRACTISING:
            continue
        for index, link in enumerate(links):
            # One suggestion per link, so one cause doesn't fill the whole list.
            if finding.rule not in link.get("rules", []) or index in used:
                continue
            for level in link.get("levels", []):
                title = provider.level_title(level)
                if title and level not in chosen and not provider.is_solved(level):
                    used.add(index)
                    chosen[level] = {
                        "level": level,
                        "title": title,
                        "because": finding.title,
                        "rule": finding.rule,
                        "why": link.get("why", ""),
                        "command": f"athena games play {level}",
                    }
                    break
    return tuple(list(chosen.values())[:limit])


def added_to(report: Report) -> Report:
    """The report with its suggestions. Kept apart from judging, as it depends on your progress."""
    return replace(report, practice=suggestions(report))
