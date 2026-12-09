"""Handling real names, which can't be checked against sites the way usernames can.

Sites look accounts up by username, so a name turns into searches for you to open, along with
usernames the person might use. Those aren't checked automatically: each one means hundreds of
requests, and common names would match plenty of strangers.
"""

import re
import unicodedata

_NAME = re.compile(r"[^\W\d_]+(?:['’.\-]?[^\W\d_]+)*\.?(?:\s+[^\W\d_]+(?:['’.\-]?[^\W\d_]+)*\.?)+")
MAX_NAME_LENGTH = 100


class InvalidNameError(ValueError):
    """The name can't be searched for."""


def is_name(text: str) -> bool:
    """Treat anything with a space as a real name, since usernames can't contain one."""
    return len(text.split()) > 1


def validate_name(name: str) -> str:
    name = " ".join(name.split())
    if len(name) > MAX_NAME_LENGTH or not _NAME.fullmatch(name):
        raise InvalidNameError(
            "Names can only use letters, spaces, apostrophes, dots and dashes (up to 100)."
        )
    return name


def username_variants(name: str) -> list[str]:
    """Suggest usernames someone with this name might use, like janedoe or jdoe."""
    parts = [_plain(part) for part in name.split()]
    parts = [part for part in parts if part]
    if len(parts) < 2:
        return []
    first, last = parts[0], parts[-1]
    variants = [
        f"{first}{last}",
        f"{first}.{last}",
        f"{first}_{last}",
        f"{first}-{last}",
        f"{first[0]}{last}",
        f"{first}{last[0]}",
    ]
    if len(parts) > 2:
        variants.insert(1, "".join(parts))
    return list(dict.fromkeys(variants))


def _plain(part: str) -> str:
    ascii_part = unicodedata.normalize("NFKD", part).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]", "", ascii_part.casefold())
