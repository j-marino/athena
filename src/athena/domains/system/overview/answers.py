"""Answers to questions about this machine, from the same checks as the overview."""

from dataclasses import replace

from athena import __version__
from athena.contract import Report
from athena.domains.system.overview import collect, render, rules


def report(sections: tuple[str, ...], prefixes: tuple[str, ...] = ()) -> Report:
    """Run the checks a question needs. With prefixes, keep only the findings it's about."""
    found = rules.report(collect.collect(), sections, __version__)
    if not prefixes:
        return found
    kept = tuple(item for item in found.findings if item.rule.startswith(prefixes))
    return replace(found, findings=kept)


def lines(found: Report) -> list[tuple[int, str, str]]:
    """Everything the checks said, explained, since you asked about it."""
    return list(render.lines(found, details=True))
