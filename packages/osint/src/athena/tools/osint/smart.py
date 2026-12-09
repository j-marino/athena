"""Smart search: turns clues about someone into focused searches and site priorities.

Clues like "works at microsoft, has a binance account" can't be checked directly, since most
services have no public way to ask. So Athena does two things with them:

- puts sites that match a clue first in the lookup, and marks them
- builds web searches that combine the username or name with each clue, for you to open and read

Athena never fetches those searches itself, and a matching clue doesn't prove anything about who
owns an account. This is rule-based: there's no AI involved.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import quote_plus

from athena.core.sanitize import sanitize
from athena.tools.osint.settings import QUERY_PLACEHOLDER
from athena.tools.osint.sites import SiteCatalog

ClueKind = Literal["work", "account", "other"]
MAX_CLUES = 8

_SPLIT = re.compile(r"[,;\n]|\s+and\s+", re.IGNORECASE)
_WORK = re.compile(
    r"^(?:(?:he|she|they)\s+)?(?:works?|working|employed|interns?)\s+(?:at|for|by|with)\s+(.+)$",
    re.IGNORECASE,
)
_ACCOUNT = re.compile(
    r"^(?:(?:he|she|they)\s+)?(?:has|have|got|owns?|uses?)\s+(?:an?\s+|the\s+)?(.+?)"
    r"(?:\s+(?:account|profile|page|acc))?$",
    re.IGNORECASE,
)
_ACCOUNT_SUFFIX = re.compile(r"^(.+?)\s+(?:account|profile|page|user)$", re.IGNORECASE)
# Services with no public profile lookup, where a search of their own domain is still useful.
KNOWN_DOMAINS = {
    "binance": "binance.com",
    "coinbase": "coinbase.com",
    "discord": "discord.com",
    "github": "github.com",
    "gitlab": "gitlab.com",
    "instagram": "instagram.com",
    "kraken": "kraken.com",
    "linkedin": "linkedin.com",
    "reddit": "reddit.com",
    "steam": "steamcommunity.com",
    "tiktok": "tiktok.com",
    "twitter": "x.com",
    "x": "x.com",
    "youtube": "youtube.com",
}


@dataclass(frozen=True)
class Clue:
    text: str
    term: str
    kind: ClueKind


@dataclass(frozen=True)
class SearchLink:
    query: str
    url: str


def parse_clues(text: str) -> list[Clue]:
    """Split free text into clues, working out the key term of each."""
    clues: list[Clue] = []
    seen: set[str] = set()
    for part in _SPLIT.split(sanitize(text)):
        clue = _parse_clue(part.strip())
        if clue and clue.term.casefold() not in seen:
            seen.add(clue.term.casefold())
            clues.append(clue)
    return clues[:MAX_CLUES]


def _parse_clue(text: str) -> Clue | None:
    if not text:
        return None
    if match := _WORK.match(text):
        return Clue(text, _clean(match[1]), "work")
    if match := _ACCOUNT.match(text):
        return Clue(text, _clean(match[1]), "account")
    if match := _ACCOUNT_SUFFIX.match(text):
        return Clue(text, _clean(match[1]), "account")
    return Clue(text, _clean(text), "other")


def _clean(term: str) -> str:
    return term.strip().strip("\"'.").strip()


def matching_site_names(clues: Iterable[Clue], names: Iterable[str]) -> set[str]:
    """Find the sites a clue mentions, by whole word, so "x" can't match every name with an x."""
    terms = [clue.term.casefold() for clue in clues]
    matched = set()
    for name in names:
        lowered = name.casefold()
        for term in terms:
            if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", lowered):
                matched.add(name)
                break
    return matched


def matching_categories(clues: Iterable[Clue], catalog: SiteCatalog) -> set[str]:
    categories = {site.category.casefold() for site in catalog.checkable}
    return {clue.term.casefold() for clue in clues} & categories


def clue_matches(clues: list[Clue], catalog: SiteCatalog) -> set[str]:
    """Return the names of every site related to a clue, by name or by category."""
    sites = [*catalog.checkable, *catalog.manual]
    matched = matching_site_names(clues, [site.name for site in sites])
    categories = matching_categories(clues, catalog)
    matched |= {site.name for site in sites if site.category.casefold() in categories}
    return matched


def build_searches(
    identifiers: Iterable[str], clues: Iterable[Clue], search_url: str
) -> list[SearchLink]:
    """Build a search per identifier (a username or name), alone and combined with each clue."""
    clues = list(clues)
    queries: list[str] = []
    for identifier in identifiers:
        quoted = f'"{identifier}"'
        queries.append(quoted)
        for clue in clues:
            queries.extend(_queries_for(quoted, clue))
    unique = list(dict.fromkeys(queries))
    return [
        SearchLink(query, search_url.replace(QUERY_PLACEHOLDER, quote_plus(query)))
        for query in unique
    ]


def _queries_for(quoted: str, clue: Clue) -> list[str]:
    term = clue.term
    if clue.kind == "work":
        return [f'{quoted} "{term}"', f'site:linkedin.com/in {quoted} "{term}"']
    domain = KNOWN_DOMAINS.get(term.casefold())
    if domain:
        return [f"{quoted} site:{domain}"]
    return [f'{quoted} "{term}"']
