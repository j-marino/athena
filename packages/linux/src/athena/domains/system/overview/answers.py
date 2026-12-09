"""Answers to questions about this machine, from the same checks as the overview."""

import shutil
from dataclasses import replace

from athena import __version__
from athena.contract import Report
from athena.core import practice
from athena.domains.system.overview import collect, render, rules


def report(sections: tuple[str, ...], prefixes: tuple[str, ...] = ()) -> Report:
    """Run the checks a question needs. With prefixes, keep only the findings it's about."""
    found = rules.report(collect.collect(), sections, __version__)
    if prefixes:
        kept = tuple(item for item in found.findings if item.rule.startswith(prefixes))
        found = replace(found, findings=kept)
    return practice.added_to(found)


def lines(found: Report) -> list[tuple[int, str, str]]:
    """Everything the checks said, explained, since you asked about it.

    It's the overview's own layout, as plain text, so an answer reads the same as the overview.
    """
    width = min(shutil.get_terminal_size().columns, 100)
    text = render.text(found, details=True, width=width)
    return [(0, line, "") for line in text.rstrip("\n").splitlines()]
