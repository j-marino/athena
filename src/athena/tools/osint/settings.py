"""Optional settings, from ~/.config/athena/osint.toml.

    search_url = "https://www.google.com/search?q={query}"

    [major_sites]
    Instagram = "https://www.instagram.com/{account}/"
    GitHub = "https://github.com/{account}"

Listing `major_sites` replaces the default list.
"""

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, quote_plus, urlsplit

from athena.core.sanitize import sanitize
from athena.tools.osint.sites import ACCOUNT_PLACEHOLDER, MANUAL_ONLY

DEFAULT_SEARCH_URL = "https://duckduckgo.com/?q={query}"
QUERY_PLACEHOLDER = "{query}"
# Platforms' own people searches, opened in your browser. Sites without one use a web search.
PEOPLE_SEARCHES = {
    "Facebook": "https://www.facebook.com/search/people/?q={query}",
    "LinkedIn": "https://www.linkedin.com/search/results/people/?keywords={query}",
    "TikTok": "https://www.tiktok.com/search/user?q={query}",
    "X": "https://x.com/search?q={query}&f=user",
}


class SettingsError(Exception):
    """The settings file can't be used."""


@dataclass(frozen=True)
class Settings:
    major_sites: dict[str, str] = field(default_factory=lambda: dict(MANUAL_ONLY))
    search_url: str = DEFAULT_SEARCH_URL

    def major_links(self, username: str) -> list[tuple[str, str]]:
        account = quote(username, safe="")
        return [
            (name, template.replace(ACCOUNT_PLACEHOLDER, account))
            for name, template in self.major_sites.items()
        ]

    def major_name_links(self, name: str) -> list[tuple[str, str]]:
        """Build a link per major site that looks for a person by their real name."""
        links = []
        for site, template in self.major_sites.items():
            people_search = PEOPLE_SEARCHES.get(site)
            if people_search:
                links.append((site, people_search.replace(QUERY_PLACEHOLDER, quote(name, safe=""))))
                continue
            host = (urlsplit(template).hostname or "").removeprefix("www.")
            query = quote_plus(f'"{name}" site:{host}')
            links.append((site, self.search_url.replace(QUERY_PLACEHOLDER, query)))
        return links


def default_settings_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "athena" / "osint.toml"


def load_settings(path: Path | None = None) -> Settings:
    path = path or default_settings_path()
    try:
        with path.open("rb") as file:
            data = tomllib.load(file)
    except FileNotFoundError:
        return Settings()
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SettingsError(f"Couldn't read {path}: {exc}") from exc

    search_url = data.get("search_url", DEFAULT_SEARCH_URL)
    if not _is_template(search_url, QUERY_PLACEHOLDER):
        raise SettingsError(f"{path}: search_url must be a web link containing {{query}}.")

    sites = data.get("major_sites")
    if sites is None:
        return Settings(search_url=search_url)
    if not isinstance(sites, dict) or not sites:
        raise SettingsError(f"{path}: major_sites must list at least one site.")
    for name, url in sites.items():
        if not _is_template(url, ACCOUNT_PLACEHOLDER):
            raise SettingsError(f"{path}: {name} must be a web link containing {{account}}.")
    return Settings({sanitize(name): url for name, url in sites.items()}, search_url)


def _is_template(value: object, placeholder: str) -> bool:
    if not isinstance(value, str) or placeholder not in value:
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)
