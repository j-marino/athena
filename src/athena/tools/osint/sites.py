"""The list of sites to check, from WhatsMyName (CC BY-SA 4.0) and Sherlock (MIT).

The datasets are downloaded rather than bundled, and they come from outside Athena, so every entry
is validated before use.
"""

import json
import os
import re
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit

import httpx

from athena.core.sanitize import sanitize

DATASET_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
SHERLOCK_URL = (
    "https://raw.githubusercontent.com/sherlock-project/sherlock/master/"
    "sherlock_project/resources/data.json"
)
SHERLOCK = "sherlock"
WHATSMYNAME = "whatsmyname"
SHERLOCK_FILE_NAME = "sherlock-data.json"
MAX_DATASET_BYTES = 32 * 1024 * 1024
ACCOUNT_PLACEHOLDER = "{account}"

# These ban automated access, so Athena never contacts them: you check them yourself in a browser.
MANUAL_ONLY = {
    "Facebook": "https://www.facebook.com/{account}",
    "Instagram": "https://www.instagram.com/{account}/",
    "LinkedIn": "https://www.linkedin.com/in/{account}",
    "Snapchat": "https://www.snapchat.com/add/{account}",
    "Threads": "https://www.threads.com/@{account}",
    "TikTok": "https://www.tiktok.com/@{account}",
    "X": "https://x.com/{account}",
}
MANUAL_ONLY_DOMAINS = (
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "snapchat.com",
    "threads.com",
    "threads.net",
    "tiktok.com",
    "twitter.com",
    "x.com",
)
# Catches third-party mirrors of those platforms, like Imginn or archive.org copies.
MANUAL_ONLY_NAME_WORDS = (
    "facebook",
    "instagram",
    "linkedin",
    "snapchat",
    "threads",
    "tiktok",
    "twitter",
)
# Dataset headers that only describe the response format, so they're safe to send.
SENT_HEADERS = frozenset({"accept", "accept-language"})
# Dataset headers that are ignored: Athena keeps its own honest user agent, and a site that insists
# on looking like a browser will simply come back as unclear.
IGNORED_HEADERS = frozenset({"user-agent", "cache-control"})
# Linking someone's name to these could seriously harm them, so they're never checked.
EXCLUDED_CATEGORY_WORDS = ("nsfw", "dating", "health", "political")
# Sherlock has no categories and its NSFW flag misses some, so sensitive sites are listed by name,
# along with piracy and cracking sites that your IP address shouldn't be sent to.
SHERLOCK_EXCLUDED_NAMES = frozenset(
    {
        "1337x",
        "archive of our own",
        "babyru",
        "breachsta.rs forum",
        "cracked forum",
        "gesundheitsfrage",
        "nyaa.si",
        "patched",
        "royalcams",
        "spells8",
        "znanylekarz.pl",
    }
)


# These report that any username exists, tested with a made-up name. Their responses can't tell
# real accounts from fake ones, so checking them would only add wrong answers. They're listed per
# source, as one source can have a working check for a site where the other's is unreliable.
WHATSMYNAME_FALSE_POSITIVES = frozenset({"mastodon api"})
SHERLOCK_FALSE_POSITIVES = frozenset(
    {
        "apple developer",
        "apple discussions",
        "authorstream",
        "codolio",
        "cssbattle",
        "f3.cool",
        "geeksforgeeks",
        "hashnode",
        "instapaper",
        "mercadolivre",
        "odysee",
        "pcgamer",
        "shelf",
        "velomania",
    }
)


class SitesError(Exception):
    """The site list could not be loaded."""


Rule = Literal["strings", "status", "message", "redirect"]


@dataclass(frozen=True)
class Site:
    """A site that can be checked automatically.

    The "strings" rule, from WhatsMyName, needs specific text to confirm an account. The others,
    from Sherlock, mostly look for signs of a missing account, so their finds are only likely.
    """

    name: str
    category: str
    check_url: str
    profile_url: str
    exists_code: int
    exists_string: str
    missing_code: int
    missing_string: str
    strip_chars: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    source: str = WHATSMYNAME
    rule: Rule = "strings"
    error_codes: tuple[int, ...] = ()
    error_messages: tuple[str, ...] = ()
    follow_redirects: bool = False
    username_pattern: str | None = None

    def _account(self, username: str) -> str:
        for char in self.strip_chars:
            username = username.replace(char, "")
        return quote(username, safe="")

    def url_to_check(self, username: str) -> str:
        return self.check_url.replace(ACCOUNT_PLACEHOLDER, self._account(username))

    def url_to_show(self, username: str) -> str:
        return self.profile_url.replace(ACCOUNT_PLACEHOLDER, self._account(username))


@dataclass(frozen=True)
class ManualSite:
    """A site Athena never contacts. The link is for you to open and check yourself."""

    name: str
    category: str
    url_template: str

    def url_for(self, username: str) -> str:
        return self.url_template.replace(ACCOUNT_PLACEHOLDER, quote(username, safe=""))


@dataclass(frozen=True)
class SiteCatalog:
    checkable: list[Site] = field(default_factory=list)
    manual: list[ManualSite] = field(default_factory=list)
    # Set when an optional source couldn't be used, so the lookup was less thorough than usual.
    warning: str | None = None

    def in_category(self, category: str) -> "SiteCatalog":
        wanted = category.casefold()
        return replace(
            self,
            checkable=[site for site in self.checkable if site.category.casefold() == wanted],
            manual=[site for site in self.manual if site.category.casefold() == wanted],
        )

    def without_sherlock(self) -> "SiteCatalog":
        return replace(self, checkable=[s for s in self.checkable if s.source != SHERLOCK])


def parse_catalog(dataset: dict) -> SiteCatalog:
    """Sort the dataset's sites into what's checked, what's manual and what's left out."""
    entries = dataset.get("sites") if isinstance(dataset, dict) else None
    if not isinstance(entries, list) or not entries:
        raise SitesError("The site list has an unexpected format.")
    checkable: list[Site] = []
    manual = [ManualSite(name, "social", url) for name, url in MANUAL_ONLY.items()]
    for entry in entries:
        if not _is_valid(entry) or _is_left_out(entry):
            continue
        name = sanitize(entry["name"])
        category = sanitize(entry["cat"])
        profile_url = _profile_url(entry)
        if entry.get("protection"):
            # Bot protection makes automatic results unreliable.
            if ACCOUNT_PLACEHOLDER in profile_url:
                manual.append(ManualSite(name, category, profile_url))
            continue
        checkable.append(
            Site(
                name=name,
                category=category,
                check_url=entry["uri_check"],
                profile_url=profile_url,
                exists_code=entry["e_code"],
                exists_string=entry["e_string"],
                missing_code=entry["m_code"],
                missing_string=entry["m_string"],
                strip_chars=_strip_chars(entry),
                headers=_headers_to_send(entry),
            )
        )
    return SiteCatalog(checkable, manual)


def _is_valid(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    text_fields = ("name", "cat", "uri_check", "e_string", "m_string")
    if not all(isinstance(entry.get(key), str) for key in text_fields):
        return False
    if not all(type(entry.get(key)) is int for key in ("e_code", "m_code")):
        return False
    # Without text to look for, any page would match and every check would look like a hit.
    if not entry["e_string"] or not entry["m_string"]:
        return False
    return ACCOUNT_PLACEHOLDER in entry["uri_check"] and _is_web_url(entry["uri_check"])


def _is_web_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def _is_left_out(entry: dict) -> bool:
    # Only plain GET requests are made. Anything needing cookies, tokens or a forged origin is out.
    if "post_body" in entry or not _headers_are_harmless(entry) or entry.get("valid") is False:
        return True
    category = entry["cat"].casefold()
    if any(word in category for word in EXCLUDED_CATEGORY_WORDS):
        return True
    name = entry["name"].casefold()
    if name in WHATSMYNAME_FALSE_POSITIVES or any(w in name for w in MANUAL_ONLY_NAME_WORDS):
        return True
    return _is_manual_only_host(urlsplit(entry["uri_check"]).hostname or "")


def _headers_are_harmless(entry: dict) -> bool:
    headers = entry.get("headers", {})
    if not isinstance(headers, dict):
        return False
    return all(
        isinstance(name, str)
        and isinstance(value, str)
        and name.casefold() in SENT_HEADERS | IGNORED_HEADERS
        for name, value in headers.items()
    )


def _headers_to_send(entry: dict) -> tuple[tuple[str, str], ...]:
    return tuple(
        (name, value)
        for name, value in entry.get("headers", {}).items()
        if name.casefold() in SENT_HEADERS
    )


def _is_manual_only_host(host: str) -> bool:
    host = host.casefold()
    return any(host == domain or host.endswith(f".{domain}") for domain in MANUAL_ONLY_DOMAINS)


def _profile_url(entry: dict) -> str:
    pretty = entry.get("uri_pretty")
    if isinstance(pretty, str) and _is_web_url(pretty):
        return pretty
    return entry["uri_check"]


def _strip_chars(entry: dict) -> str:
    value = entry.get("strip_bad_char")
    return value if isinstance(value, str) else ""


def parse_sherlock(dataset: object, whatsmyname: dict) -> list[Site]:
    """Convert Sherlock's sites, skipping any domain WhatsMyName already has a rule for.

    That includes domains WhatsMyName left out as sensitive, so they can't come back this way.
    """
    if not isinstance(dataset, dict):
        raise SitesError("The Sherlock site list has an unexpected format.")
    known = {_bare_host(entry.get("uri_check")) for entry in _entries(whatsmyname)}
    sites = []
    for name, entry in dataset.items():
        site = _sherlock_site(name, entry)
        if site and _bare_host(site.check_url) not in known:
            sites.append(site)
    return sites


def _entries(dataset: dict) -> list[dict]:
    return [entry for entry in dataset.get("sites", []) if isinstance(entry, dict)]


def _bare_host(url: object) -> str:
    if not isinstance(url, str):
        return ""
    try:
        host = urlsplit(url.replace("{}", "x").replace(ACCOUNT_PLACEHOLDER, "x")).hostname
    except ValueError:
        return ""
    return (host or "").casefold().removeprefix("www.")


def _sherlock_site(name: object, entry: object) -> Site | None:
    if (
        not isinstance(name, str)
        or not isinstance(entry, dict)
        or not isinstance(entry.get("url"), str)
    ):
        return None
    if entry.get("isNSFW") or entry.get("headers") or entry.get("request_method", "GET") != "GET":
        return None
    lowered = name.casefold()
    if lowered in SHERLOCK_EXCLUDED_NAMES or lowered in SHERLOCK_FALSE_POSITIVES:
        return None
    if any(word in lowered for word in MANUAL_ONLY_NAME_WORDS):
        return None
    profile_url = entry["url"].replace("{}", ACCOUNT_PLACEHOLDER)
    probe = entry.get("urlProbe", entry["url"])
    if not isinstance(probe, str):
        return None
    check_url = probe.replace("{}", ACCOUNT_PLACEHOLDER)
    if ACCOUNT_PLACEHOLDER not in check_url or not _is_web_url(check_url):
        return None
    if ACCOUNT_PLACEHOLDER not in profile_url or not _is_web_url(profile_url):
        return None
    if _is_manual_only_host(urlsplit(check_url).hostname or ""):
        return None
    rule = _sherlock_rule(entry)
    if rule is None:
        return None
    pattern = entry.get("regexCheck")
    if pattern is not None and not _is_valid_pattern(pattern):
        return None
    return Site(
        name=sanitize(name),
        category=SHERLOCK,
        check_url=check_url,
        profile_url=profile_url,
        exists_code=0,
        exists_string="",
        missing_code=0,
        missing_string="",
        source=SHERLOCK,
        rule=rule,
        error_codes=_as_ints(entry.get("errorCode")),
        error_messages=_as_strings(entry.get("errorMsg")),
        follow_redirects=rule != "redirect",
        username_pattern=pattern,
    )


def _sherlock_rule(entry: dict) -> Rule | None:
    error_type = entry.get("errorType")
    if error_type == "status_code":
        return "status"
    if error_type == "response_url":
        return "redirect"
    if error_type == "message" and _as_strings(entry.get("errorMsg")):
        return "message"
    return None


def _as_ints(value: object) -> tuple[int, ...]:
    values = value if isinstance(value, list) else [value]
    return tuple(item for item in values if type(item) is int)


def _as_strings(value: object) -> tuple[str, ...]:
    values = value if isinstance(value, list) else [value]
    return tuple(item for item in values if isinstance(item, str) and item)


def _is_valid_pattern(pattern: object) -> bool:
    if not isinstance(pattern, str):
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def is_manual_only_url(url: str) -> bool:
    """Whether a link is on a platform Athena must never contact, even through a redirect."""
    try:
        return _is_manual_only_host(urlsplit(url).hostname or "")
    except ValueError:
        return False


def default_cache_path() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "athena" / "wmn-data.json"


def sherlock_cache_path(path: Path) -> Path:
    return path.with_name(SHERLOCK_FILE_NAME)


def load_sites(path: Path | None = None) -> SiteCatalog:
    """Load the cached site lists, downloading them the first time.

    Sherlock's list only adds to the lookup, so a problem with it doesn't stop one from running.
    """
    path = path or default_cache_path()
    if not path.exists():
        update_sites(path)
    try:
        dataset = json.loads(path.read_text(encoding="utf-8"))
        catalog = parse_catalog(dataset)
    except (OSError, ValueError) as exc:
        raise SitesError(
            f"Couldn't read the site list. Try: athena osint update-sites ({exc})"
        ) from exc
    return _with_sherlock(catalog, dataset, sherlock_cache_path(path))


def _with_sherlock(catalog: SiteCatalog, dataset: dict, path: Path) -> SiteCatalog:
    try:
        if not path.exists():
            update_sherlock(path)
        sherlock = json.loads(path.read_text(encoding="utf-8"))
        extra = parse_sherlock(sherlock, dataset)
    except (OSError, ValueError, SitesError) as exc:
        warning = f"Checked without Sherlock's sites: {exc}"
        return replace(catalog, warning=warning)
    return replace(catalog, checkable=[*catalog.checkable, *extra])


def update_sites(path: Path | None = None, *, transport: httpx.BaseTransport | None = None) -> int:
    """Download the site list and return how many sites can be checked.

    A bad download never replaces a working list.
    """
    path = path or default_cache_path()
    try:
        data = _download(transport)
        catalog = parse_catalog(json.loads(data))
        _write_atomically(path, data)
    except (OSError, ValueError, httpx.HTTPError) as exc:
        raise SitesError(f"Couldn't download the site list: {exc}") from exc
    return len(catalog.checkable)


def update_sherlock(path: Path, *, transport: httpx.BaseTransport | None = None) -> None:
    """Download Sherlock's site list. A bad download never replaces a working list."""
    try:
        data = _download(transport, SHERLOCK_URL)
        if not isinstance(json.loads(data), dict):
            raise SitesError("it has an unexpected format")
        _write_atomically(path, data)
    except (OSError, ValueError, httpx.HTTPError) as exc:
        raise SitesError(f"Couldn't download Sherlock's site list: {exc}") from exc


def _write_atomically(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp.write(data)
    os.replace(temp.name, path)


def _download(transport: httpx.BaseTransport | None, url: str = DATASET_URL) -> bytes:
    with httpx.Client(timeout=30, follow_redirects=True, transport=transport) as client:
        with client.stream("GET", url) as response:
            response.raise_for_status()
            chunks = bytearray()
            for chunk in response.iter_bytes():
                chunks += chunk
                if len(chunks) > MAX_DATASET_BYTES:
                    raise SitesError("The site list is unexpectedly large.")
    return bytes(chunks)
