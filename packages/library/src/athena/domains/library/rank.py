"""Smoothed BM25+, so a word in most entries still counts for a little."""

import math

from . import format as fmt

K1, B, DELTA = 1.2, 0.75, 1.0
WEIGHTS = (10, 5, 3, 1)  # title, tags, avoid, body
HOST_BOOST = 0.25
DEAD_END_BOOST = 0.5
STALE_FACTOR = 0.5


def idf(total: int, containing: int) -> float:
    """Always above zero, even for a word in every entry."""
    return math.log(1.0 + (max(total - containing, 0) + 0.5) / (containing + 0.5))


def weighted_terms(entry: fmt.Entry) -> tuple[dict[str, int], int]:
    counts: dict[str, int] = {}
    length = 0
    fields = (entry.title, " ".join(entry.tags), entry.section("Avoid"), entry.body)
    for text, weight in zip(fields, WEIGHTS, strict=True):
        for word in fmt.tokens(text):
            counts[word] = counts.get(word, 0) + weight
            length += weight
    return counts, length


def scores(
    words: list[str],
    entries: list[fmt.Entry],
    total: int,
    containing: dict[str, int],
    host: set[str],
    demotes: list[int],
) -> list[float]:
    words = list(dict.fromkeys(words))
    documents = [weighted_terms(entry) for entry in entries]
    average = sum(length for _counts, length in documents) / max(len(documents), 1) or 1.0
    found = []
    for entry, (counts, length), lowered in zip(entries, documents, demotes, strict=True):
        score, matched = 0.0, 0
        for word in words:
            frequency = counts.get(word, 0)
            if not frequency:
                continue
            matched += 1
            norm = K1 * (1 - B + B * length / average) + frequency
            score += idf(total, containing.get(word, 0)) * ((K1 + 1) * frequency / norm + DELTA)
        coverage = 0.5 + 0.5 * (matched / len(words)) if words else 0.5
        boost = 1.0
        if host & {item.lower() for item in entry.applies_to}:
            boost += HOST_BOOST
        if entry.kind == "attempt" and entry.outcome == "dead_end":
            boost += DEAD_END_BOOST
        found.append(score * coverage * boost / (1.0 + lowered))
    return found
