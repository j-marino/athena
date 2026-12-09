"""Offers to inspect a copied web address. Nothing is contacted until you choose it."""

import re

from athena.core.suggestion import Suggestion

_URL = re.compile(r"^https?://[^\s<>\"'`]+$", re.IGNORECASE)


def suggest(text: str) -> list[Suggestion]:
    text = text.strip()
    if not _URL.match(text) or len(text) > 2000:
        return []
    return [
        Suggestion(
            "web",
            "Inspect this page with the Web tool",
            "inspect",
            text,
            "Reads the page and a few common files for clues. It asks first if the site isn't "
            "in your scope.",
        )
    ]
