"""Checks whether an account with a given username exists on each site."""

import asyncio
import re
from collections.abc import AsyncIterator, Iterable
from dataclasses import asdict, dataclass
from typing import Literal

import httpx

from athena.tools.osint.sites import SHERLOCK, WHATSMYNAME, Site, is_manual_only_url

USERNAME_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,64}")
MAX_CONCURRENT = 20
REQUEST_TIMEOUT = 10.0
# Also covers responses that keep trickling in slowly, which a read timeout alone wouldn't stop.
SITE_DEADLINE = 15.0
MAX_BODY_BYTES = 1024 * 1024
USER_AGENT = "athena-osint"
MAX_REDIRECTS = 5
# Signs of a challenge page rather than a real profile, which a loose rule would count as a find.
BLOCK_MARKERS = (
    "access denied",
    "attention required",
    "captcha",
    "cf-browser-verification",
    "just a moment",
    "verify you are human",
)
MISSING_CODES = (404, 410)

Status = Literal["found", "not_found", "unknown"]


class UsernameError(ValueError):
    """The username can't be looked up."""


@dataclass(frozen=True)
class LookupResult:
    site: str
    category: str
    url: str
    status: Status
    detail: str | None = None
    source: str = WHATSMYNAME

    @property
    def is_likely_only(self) -> bool:
        """Found using a looser rule, so it's more likely to be wrong than a confirmed find."""
        return self.status == "found" and self.source == SHERLOCK

    def to_dict(self) -> dict:
        return asdict(self)


def validate_username(username: str) -> str:
    username = username.strip().removeprefix("@")
    if not USERNAME_PATTERN.fullmatch(username):
        raise UsernameError(
            "Usernames can only use letters, numbers, dots, dashes and underscores (up to 64)."
        )
    return username


def classify(site: Site, status_code: int, body: str) -> Status:
    """Only report an answer when a response clearly fits one of the site's two known patterns.

    Anything else, such as a block page or a redesigned site, is unknown. It's never "not found".
    """
    if site.rule != "strings":
        return _classify_loose(site, status_code, body)
    exists = status_code == site.exists_code and site.exists_string in body
    missing = status_code == site.missing_code and site.missing_string in body
    if exists and not missing:
        return "found"
    if missing and not exists:
        return "not_found"
    return "unknown"


def _classify_loose(site: Site, status_code: int, body: str) -> Status:
    """Apply Sherlock's rules, which have no text confirming that an account exists."""
    ok = 200 <= status_code < 300
    lowered = body[:65536].casefold()
    blocked = any(marker in lowered for marker in BLOCK_MARKERS)
    if site.rule == "message":
        if any(message in body for message in site.error_messages):
            return "not_found"
        return "found" if ok and body.strip() and not blocked else "unknown"
    if site.rule == "redirect":
        if 300 <= status_code < 400 or status_code in MISSING_CODES:
            return "not_found"
        return "found" if ok and not blocked else "unknown"
    if status_code in site.error_codes or status_code in MISSING_CODES:
        return "not_found"
    return "found" if ok and not blocked else "unknown"


async def _refuse_manual_only(request: httpx.Request) -> None:
    """Stop a redirect from reaching a platform Athena must never contact."""
    if is_manual_only_url(str(request.url)):
        raise httpx.UnsupportedProtocol("Refused a request to a platform that bans automation.")


async def check_site(client: httpx.AsyncClient, site: Site, username: str) -> LookupResult:
    url = site.url_to_show(username)
    if site.username_pattern and not re.search(site.username_pattern, username):
        # The site doesn't allow this username, so there's nothing to ask it.
        return LookupResult(site.name, site.category, url, "not_found", source=site.source)
    try:
        async with asyncio.timeout(SITE_DEADLINE):
            request_url = site.url_to_check(username)
            async with client.stream(
                "GET",
                request_url,
                headers=dict(site.headers),
                follow_redirects=site.follow_redirects,
            ) as response:
                body = await _read_limited(response)
                status = classify(site, response.status_code, body)
                return LookupResult(site.name, site.category, url, status, source=site.source)
    # A failed check of any kind only means this one site gave no answer.
    except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, OSError, UnicodeError) as exc:
        return LookupResult(
            site.name, site.category, url, "unknown", type(exc).__name__, site.source
        )


async def _read_limited(response: httpx.Response) -> str:
    chunks = bytearray()
    async for chunk in response.aiter_bytes():
        chunks += chunk
        if len(chunks) >= MAX_BODY_BYTES:
            break
    return chunks[:MAX_BODY_BYTES].decode("utf-8", errors="replace")


async def lookup(
    username: str,
    sites: Iterable[Site],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> AsyncIterator[LookupResult]:
    """Check each site once, yielding results as they finish. Stopping cancels what's in flight."""
    username = validate_username(username)
    limit = asyncio.Semaphore(MAX_CONCURRENT)

    async with httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT},
        timeout=REQUEST_TIMEOUT,
        # WhatsMyName's rules describe the first response, and some treat a redirect as "missing".
        follow_redirects=False,
        max_redirects=MAX_REDIRECTS,
        event_hooks={"request": [_refuse_manual_only]},
        limits=httpx.Limits(max_connections=MAX_CONCURRENT),
        transport=transport,
    ) as client:

        async def check(site: Site) -> LookupResult:
            async with limit:
                return await check_site(client, site, username)

        tasks = [asyncio.create_task(check(site)) for site in sites]
        try:
            for finished in asyncio.as_completed(tasks):
                yield await finished
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
