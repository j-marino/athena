"""Potential learning resources: free pages that teach what a finding is about.

The links are in `athena/data/learning.json`. Each was checked to load and be on topic when it
was added. Athena never fetches them: they're only shown, and opened if you choose one.
"""

import functools
import json
import re
from dataclasses import dataclass

from athena.core import parts
from athena.core.findings import Finding

MAX_RESOURCES = 3


@dataclass(frozen=True)
class Resource:
    title: str
    url: str
    site: str
    why: str


def _tables() -> tuple[tuple, dict]:
    """Which topics fit which findings. Each part knows its own."""
    topics: tuple = ()
    categories: dict[str, str] = {}
    for provider in parts.providers("learning_topics"):
        topics += provider.TOPICS
        categories = {**categories, **provider.CATEGORIES}
    return topics, categories


@functools.cache
def _compiled() -> tuple:
    return tuple((re.compile(pattern, re.IGNORECASE), topic) for pattern, topic in _tables()[0])


def _merged_links() -> dict:
    merged: dict = {}
    for file in parts.data_files("learning.json"):
        merged.update(json.loads(file.read_text(encoding="utf-8")))
    return merged


@functools.cache
def _library() -> dict[str, tuple[Resource, ...]]:
    try:
        data = _merged_links()
    except (OSError, ValueError):
        return {}
    library = {}
    for topic, items in data.items():
        if topic.startswith("_") or not isinstance(items, list):
            continue
        library[topic] = tuple(
            Resource(item["title"], item["url"], item["site"], item["why"])
            for item in items
            if isinstance(item, dict)
            and str(item.get("url", "")).startswith("https://")
            and all(isinstance(item.get(key), str) for key in ("title", "site", "why"))
        )
    return library


def topics_for(finding: Finding) -> list[str]:
    """The topics a finding is about, most specific first, ending with its category's guides."""
    text = f"{finding.title}\n{finding.detail}"
    topics = [topic for pattern, topic in _compiled() if pattern.search(text)]
    general = _tables()[1].get(finding.category)
    if general:
        topics.append(general)
    return list(dict.fromkeys(topics))


def resources_for(finding: Finding, limit: int = MAX_RESOURCES) -> list[Resource]:
    """Up to limit links for a finding, taking one from each topic in turn for variety.

    Flags and warnings get none, since there's nothing to learn from them.
    """
    if finding.kind in ("flag", "warning") or finding.title == "Next steps":
        return []
    library = _library()
    queues = [list(library.get(topic, ())) for topic in topics_for(finding)]
    chosen: list[Resource] = []
    while len(chosen) < limit and any(queues):
        for queue in queues:
            if queue and len(chosen) < limit:
                resource = queue.pop(0)
                if resource.url not in {item.url for item in chosen}:
                    chosen.append(resource)
    return chosen


@functools.cache
def lessons() -> dict[str, tuple[str, str]]:
    """Short built-in lessons by topic: (title, text). They work offline."""
    found: dict[str, tuple[str, str]] = {}
    for file in parts.data_files("lessons.json"):
        try:
            data = json.loads(file.read_text(encoding="utf-8"))["lessons"]
        except (OSError, ValueError, KeyError):
            continue
        for topic, item in data.items():
            if isinstance(item, dict) and isinstance(item.get("title"), str):
                found.setdefault(topic, (item["title"], item["text"]))
    return found


def lesson_for(finding: Finding) -> tuple[str, str, str] | None:
    """(topic, title, text) of the lesson that fits a finding best, if there is one."""
    library = lessons()
    for topic in topics_for(finding):
        if topic in library:
            return (topic, *library[topic])
    return None


def links_for(topic: str) -> list[Resource]:
    return list(_library().get(topic, ()))


def getting_started() -> list[Resource]:
    return list(_library().get("general", ()))
