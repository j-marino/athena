"""What the OSINT tool offers the assistant. Nothing is looked up until a suggestion is chosen."""

import re

from athena.core.suggestion import Suggestion
from athena.tools.osint.lookup import USERNAME_PATTERN
from athena.tools.osint.names import is_name
from athena.tools.osint.profiles import ProfileStore

TOOL_NAME = "osint"
LOOKUP = "lookup"
SHOW_PROFILE = "show_profile"
NEW_PROFILE = "new_profile"
ADD_LINK = "add_link"
MAX_ITEMS = 3

_HANDLE = re.compile(r"(?<![\w@./])@([A-Za-z0-9._-]{2,64})(?![\w@])")
_EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._+-]+)@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_URL = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
_NAME_LIKE = re.compile(
    r"(?:[^\W\d_][^\W\d_'’-]*(?:['’-][^\W\d_]+)*\s+){1,2}[^\W\d_][^\W\d_'’-]*(?:['’-][^\W\d_]+)*"
)


def suggest(text: str, store: ProfileStore | None = None) -> list[Suggestion]:
    store = store or ProfileStore()
    profiles = _matching_profiles(text, store)
    matched_names = {profile.name.casefold() for profile in profiles}
    return [
        *[
            Suggestion(
                TOOL_NAME,
                f"Open profile: {profile.name}",
                SHOW_PROFILE,
                profile.slug,
                f"You have a saved profile for {profile.name}.",
            )
            for profile in profiles[:MAX_ITEMS]
        ],
        *_handles(text),
        *_emails(text),
        *_links(text),
        *_name_like(text, matched_names),
    ]


def _matching_profiles(text: str, store: ProfileStore) -> list:
    profiles, _errors = store.load_all()
    return [p for p in profiles if any(_contains(text, term) for term in (p.name, *p.usernames))]


def _contains(text: str, term: str) -> bool:
    return bool(re.search(rf"(?<!\w){re.escape(term)}(?!\w)", text, re.IGNORECASE))


def _lookup(username: str, preview: str) -> Suggestion:
    return Suggestion(TOOL_NAME, f"Look up {username}", LOOKUP, username, preview)


def _handles(text: str) -> list[Suggestion]:
    handles = list(dict.fromkeys(match[1].rstrip(".") for match in _HANDLE.finditer(text)))
    return [
        _lookup(handle, "Fills in a username lookup. Nothing is contacted until you press Enter.")
        for handle in handles[:MAX_ITEMS]
    ]


def _emails(text: str) -> list[Suggestion]:
    parts = list(dict.fromkeys(match[1] for match in _EMAIL.finditer(text)))
    return [
        _lookup(part, "From the part of an email before the @. People often reuse this.")
        for part in parts[:MAX_ITEMS]
        if USERNAME_PATTERN.fullmatch(part)
    ]


def _links(text: str) -> list[Suggestion]:
    urls = list(dict.fromkeys(match.group().rstrip(".,;:!?)]}") for match in _URL.finditer(text)))
    return [
        Suggestion(
            TOOL_NAME, "Add link to a profile", ADD_LINK, url, f"Adds it as unverified:\n{url}"
        )
        for url in urls[:MAX_ITEMS]
    ]


def _name_like(text: str, already_matched: set[str]) -> list[Suggestion]:
    """Only a short clipboard that's entirely capitalised words counts, and it's still a guess."""
    name = " ".join(text.split())
    if not is_name(name) or not _NAME_LIKE.fullmatch(name):
        return []
    if not all(word[0].isupper() for word in name.split()) or name.casefold() in already_matched:
        return []
    note = "This is a guess based on capital letters."
    return [
        Suggestion(TOOL_NAME, f"Search for {name}", LOOKUP, name, note, "low"),
        Suggestion(TOOL_NAME, f"Create profile: {name}", NEW_PROFILE, name, note, "low"),
    ]
