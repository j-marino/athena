"""Known dead ends to add to another tool's report."""

from pathlib import Path

from athena.contract import Report
from athena.core import ssh_sign

from .state import View, visible

MAX_HINTS = 3


def _report_words(report: Report) -> set[str]:
    words = {report.tool}
    host = report.host or {}
    for key in ("os_id", "os_like"):
        words.update(str(host.get(key, "")).split())
    for finding in report.findings:
        words.add(finding.rule)
        words.update(finding.rule.split("."))
    return {word.lower() for word in words if len(word) > 2 and word != "unknown"}


def dead_end_hints(report: Report) -> list[dict]:
    libraries, _hidden = visible(Path.cwd())
    if not libraries:
        return []
    view = View(libraries, Path.cwd(), ssh_sign.verify_trust)
    try:
        words = _report_words(report)
        found = []
        for index in view.indexes:
            attempts = sorted(p for p in index.files() if p.startswith("entries/attempts/"))
            for relpath in attempts:
                item = view.load(index, relpath)
                if not item or not item.trusted or not item.for_preflight or item.stale:
                    continue
                entry = item.entry
                if entry.outcome != "dead_end":
                    continue
                if words & {name.lower() for name in (*entry.tags, *entry.applies_to)}:
                    avoid = entry.prose("Avoid") or entry.prose("Summary")
                    found.append({"id": entry.id, "title": entry.title, "avoid": avoid})
                    if len(found) == MAX_HINTS:
                        return found
        return found[:MAX_HINTS]
    finally:
        view.close()
