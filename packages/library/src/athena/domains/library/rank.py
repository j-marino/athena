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


# Library v2: ranking from the index's cached terms, with what agents said about each entry.

# A few words agents use for the same thing. Only questions are widened, at half weight.
SYNONYMS = {
    "crash": ("error", "exception", "fail"),
    "error": ("exception", "fail"),
    "broken": ("fail", "error", "bug"),
    "wrong": ("incorrect", "bug"),
    "slow": ("performance", "timeout", "speed"),
    "hang": ("timeout", "deadlock"),
    "flaky": ("intermittent", "race"),
    "test": ("pytest",),
    "config": ("setting", "option"),
    "delete": ("remove",),
    "remove": ("delete",),
}
CONFIRM_BOOST, CONFIRM_CAP = 0.3, 3
TRUSTED_BOOST = 0.5
OTHER_REPO_FACTOR = 0.3


def widen(words: list[str]) -> dict[str, float]:
    """The question's terms with their weights: its own at 1, synonyms at a half."""
    found = dict.fromkeys(words, 1.0)
    for word in words:
        for other in SYNONYMS.get(word, ()):
            found.setdefault(fmt.stem(other), 0.5)
    return found


def agreement(events: list[dict], author: str) -> dict:
    """Who confirmed an entry (never its author), and how many demotes it has."""
    confirmers = {str(e.get("by", "")) for e in events if e.get("type") == "confirm"}
    confirmers -= {"", author}
    demotes = sum(e.get("type") == "demote" for e in events)
    return {"confirmers": confirmers, "demotes": demotes}


def score_docs(
    query: dict[str, float],
    docs: list[dict],
    total: int,
    containing: dict[str, int],
    host: set[str],
    said: dict[str, dict],
    trusted: set[str] = frozenset(),
    repo_name: str = "",
) -> list[tuple[float, int]]:
    """Each doc's score and how many of the question's own terms it holds."""
    average = sum(doc["length"] for doc in docs) / max(len(docs), 1) or 1.0
    own = [word for word, weight in query.items() if weight == 1.0]
    found = []
    for doc in docs:
        counts, length = doc["terms"], doc["length"]
        score, matched = 0.0, 0
        for word, weight in query.items():
            frequency = counts.get(word, 0)
            if not frequency:
                continue
            matched += weight == 1.0
            norm = K1 * (1 - B + B * length / average) + frequency
            rarity = idf(total, containing.get(word, 0))
            score += weight * rarity * ((K1 + 1) * frequency / norm + DELTA)
        coverage = 0.5 + 0.5 * (matched / len(own)) if own else 0.5
        boost = 1.0
        if host & {item.lower() for item in doc["applies_to"]}:
            boost += HOST_BOOST
        if doc["kind"] == "attempt" and doc["outcome"] == "dead_end":
            boost += DEAD_END_BOOST
        agreed = said.get(doc["id"], {"confirmers": set(), "demotes": 0})
        boost += CONFIRM_BOOST * min(len(agreed["confirmers"]), CONFIRM_CAP)
        if doc["id"] in trusted:
            boost += TRUSTED_BOOST
        tags = {str(tag).lower() for tag in doc["tags"]}
        other = {tag[5:] for tag in tags if tag.startswith("repo:")}
        factor = OTHER_REPO_FACTOR if repo_name and other and repo_name.lower() not in other else 1
        found.append((score * coverage * boost * factor / (1.0 + agreed["demotes"]), matched))
    return found
