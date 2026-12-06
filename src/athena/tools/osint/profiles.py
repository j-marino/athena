"""Saved people profiles: one Markdown file per person, kept private and editable by hand.

The files are the only source of truth. A file that can't be parsed is reported and left alone.
"""

import os
import re
import tempfile
import unicodedata
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from athena.core.sanitize import sanitize

_DOCUMENT = re.compile(r"\A---\n(.*?)\n?---[ \t]*(?:\n(.*))?\Z", re.DOTALL)
_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_KNOWN_KEYS = {"name", "usernames", "clues", "links"}
MAX_NAME_LENGTH = 200
CONFIRMED = "confirmed"
UNVERIFIED = "unverified"


class ProfileError(Exception):
    """The profile can't be read or changed."""


@dataclass
class Link:
    url: str
    status: str = UNVERIFIED
    source: str = "manual"
    added: str = ""


@dataclass
class Profile:
    slug: str
    name: str
    usernames: list[str] = field(default_factory=list)
    clues: list[str] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    notes: str = ""
    # Fields added by hand are kept when Athena saves the file.
    extra: dict = field(default_factory=dict)

    def search_text(self) -> str:
        parts = [self.name, *self.usernames, *self.clues, self.notes]
        parts += [link.url for link in self.links]
        return "\n".join(parts).casefold()


def default_profiles_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "athena" / "osint" / "profiles"


def slugify(name: str) -> str:
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_name.casefold()).strip("-")
    return slug[:60].strip("-") or "person"


def parse_profile(slug: str, text: str) -> Profile:
    match = _DOCUMENT.match(text.replace("\r\n", "\n"))
    if not match:
        raise ProfileError("the file needs a --- header containing at least a name")
    try:
        data = yaml.safe_load(match[1])
    except yaml.YAMLError as exc:
        raise ProfileError(f"the header isn't valid YAML: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("name"), str) or not data["name"]:
        raise ProfileError("the header needs a name")
    return Profile(
        slug=slug,
        name=data["name"],
        usernames=_string_list(data, "usernames"),
        clues=_string_list(data, "clues"),
        links=_links(data.get("links")),
        notes=(match[2] or "").strip(),
        extra={key: value for key, value in data.items() if key not in _KNOWN_KEYS},
    )


def _string_list(data: dict, key: str) -> list[str]:
    value = data.get(key) or []
    if not isinstance(value, list):
        raise ProfileError(f"{key} must be a list")
    return [str(item) for item in value]


def _links(value: object) -> list[Link]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ProfileError("links must be a list")
    links = []
    for item in value:
        if isinstance(item, str):
            item = {"url": item}
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            raise ProfileError("each link needs a url")
        status = CONFIRMED if item.get("status") == CONFIRMED else UNVERIFIED
        links.append(
            Link(item["url"], status, str(item.get("source", "manual")), str(item.get("added", "")))
        )
    return links


def render_profile(profile: Profile) -> str:
    header: dict = {"name": profile.name}
    if profile.usernames:
        header["usernames"] = profile.usernames
    if profile.clues:
        header["clues"] = profile.clues
    if profile.links:
        header["links"] = [
            {"url": link.url, "status": link.status, "source": link.source, "added": link.added}
            for link in profile.links
        ]
    header.update(profile.extra)
    body = yaml.safe_dump(header, sort_keys=False, allow_unicode=True).strip()
    notes = f"\n{profile.notes}\n" if profile.notes else ""
    return f"---\n{body}\n---\n{notes}"


class ProfileStore:
    def __init__(self, root: Path | None = None) -> None:
        self.root = root or default_profiles_dir()

    def path_for(self, slug: str) -> Path:
        # Slugs can come from the command line, so this also stops them leaving the folder.
        if not _SLUG.fullmatch(slug):
            raise ProfileError(f"'{slug}' isn't a valid profile reference")
        return self.root / f"{slug}.md"

    def load_all(self) -> tuple[list[Profile], dict[str, str]]:
        """Return the readable profiles, sorted by name, and why any others couldn't be read."""
        profiles, errors = [], {}
        if not self.root.is_dir():
            return profiles, errors
        for path in sorted(self.root.glob("*.md")):
            try:
                profiles.append(parse_profile(path.stem, path.read_text(encoding="utf-8")))
            except (ProfileError, OSError, UnicodeError) as exc:
                errors[path.stem] = str(exc)
        return sorted(profiles, key=lambda p: p.name.casefold()), errors

    def get(self, slug: str) -> Profile:
        path = self.path_for(slug)
        try:
            return parse_profile(slug, path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ProfileError(f"There's no profile called '{slug}'.") from exc
        except (OSError, UnicodeError) as exc:
            raise ProfileError(f"Couldn't read '{slug}': {exc}") from exc

    def create(
        self,
        name: str,
        usernames: list[str] | None = None,
        clues: list[str] | None = None,
        notes: str = "",
    ) -> Profile:
        name = " ".join(sanitize(name).split())
        if not name:
            raise ProfileError("A profile needs a name.")
        if len(name) > MAX_NAME_LENGTH:
            raise ProfileError(f"Names can be up to {MAX_NAME_LENGTH} characters.")
        profile = Profile(
            self._free_slug(name), name, list(usernames or []), list(clues or []), notes=notes
        )
        self.save(profile)
        return profile

    def _free_slug(self, name: str) -> str:
        base = slugify(name)
        slug, number = base, 1
        # Two different people can share a name, so a clash gets its own file.
        while self.path_for(slug).exists():
            number += 1
            slug = f"{base}-{number}"
        return slug

    def save(self, profile: Profile) -> None:
        path = self.path_for(profile.slug)
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            self.root.chmod(0o700)
            # Written to a temporary file first, so a crash can't leave a half-written profile.
            handle, temp = tempfile.mkstemp(dir=self.root, prefix=".tmp-", text=True)
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                file.write(render_profile(profile))
            os.replace(temp, path)
        except OSError as exc:
            raise ProfileError(f"Couldn't save the profile: {exc}") from exc

    def delete(self, slug: str) -> None:
        try:
            self.path_for(slug).unlink()
        except FileNotFoundError as exc:
            raise ProfileError(f"There's no profile called '{slug}'.") from exc
        except OSError as exc:
            raise ProfileError(f"Couldn't delete '{slug}': {exc}") from exc

    def search(self, query: str) -> list[Profile]:
        """Find profiles containing every word of the query, in any field."""
        terms = query.casefold().split()
        profiles, _errors = self.load_all()
        return [p for p in profiles if all(term in p.search_text() for term in terms)]

    def add_link(
        self, slug: str, url: str, *, source: str = "manual", status: str = UNVERIFIED
    ) -> Profile:
        """Add a link. Links start out unverified, since a matching name proves nothing."""
        url = sanitize(url).strip()
        try:
            parts = urlsplit(url)
        except ValueError as exc:
            raise ProfileError("That isn't a valid link.") from exc
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ProfileError("Links must start with http:// or https://.")
        profile = self.get(slug)
        if not any(link.url == url for link in profile.links):
            profile.links.append(Link(url, status, sanitize(source), date.today().isoformat()))
            self.save(profile)
        return profile

    def set_link_status(self, slug: str, url: str, status: str) -> Profile:
        profile = self.get(slug)
        for link in profile.links:
            if link.url == url:
                link.status = status
        self.save(profile)
        return profile

    def remove_link(self, slug: str, url: str) -> Profile:
        profile = self.get(slug)
        profile.links = [link for link in profile.links if link.url != url]
        self.save(profile)
        return profile

    def add_details(self, slug: str, usernames: list[str], clues: list[str]) -> Profile:
        profile = self.get(slug)
        profile.usernames += [u for u in usernames if u not in profile.usernames]
        profile.clues += [c for c in clues if c not in profile.clues]
        self.save(profile)
        return profile
