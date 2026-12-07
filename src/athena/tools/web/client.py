"""HTTP requests for the web tool: in scope only, rate limited, with capped bodies."""

import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from athena.tools.web import scope

USER_AGENT = "Mozilla/5.0 (compatible; athena-web; CTF learning tool)"
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
DEFAULT_RATE = 10.0  # Requests a second, across every thread.


class RequestError(Exception):
    """A request couldn't be made."""


@dataclass(frozen=True)
class Page:
    url: str  # The URL that answered, after any redirects.
    status: int
    headers: httpx.Headers
    body: bytes
    truncated: bool
    redirects: tuple[tuple[int, str], ...] = ()  # Each redirect's status and where it pointed.
    left_scope: str | None = None  # Set when a redirect pointed outside your scope.
    cookies: tuple[str, ...] = field(default_factory=tuple)  # Raw Set-Cookie headers.

    @property
    def text(self) -> str:
        return self.body.decode(self.headers.encoding or "utf-8", "replace") if self.body else ""

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().casefold()


class RateLimiter:
    """Spaces requests out evenly, shared by every thread using it."""

    def __init__(self, per_second: float) -> None:
        self._interval = 1.0 / max(0.1, per_second)
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self, stop: threading.Event | None = None) -> None:
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + self._interval
        delay = start - time.monotonic()
        if delay > 0:
            if stop is not None:
                stop.wait(delay)
            else:
                time.sleep(delay)


class Client:
    """One per thread. Every request, including each redirect, is checked against the scope."""

    def __init__(self, limiter: RateLimiter, insecure: bool = False, timeout: float = 15) -> None:
        self._limiter = limiter
        self._http = httpx.Client(
            verify=not insecure,
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *_exc) -> None:
        self._http.close()

    def get(self, url: str, follow: bool = True, stop: threading.Event | None = None) -> Page:
        redirects: list[tuple[int, str]] = []
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            scope.check(current)
            self._limiter.wait(stop)
            if stop is not None and stop.is_set():
                raise RequestError("Stopped.")
            status, headers, body, truncated = self._fetch(current)
            location = headers.get("location")
            if follow and location and 300 <= status < 400:
                target = urljoin(current, location)
                redirects.append((status, target))
                if urlsplit(target).scheme not in ("http", "https"):
                    return self._page(current, status, headers, body, truncated, redirects)
                if not scope.in_scope(target):
                    return self._page(current, status, headers, body, truncated, redirects, target)
                current = target
                continue
            return self._page(current, status, headers, body, truncated, redirects)
        raise RequestError(
            f"More than {MAX_REDIRECTS} redirects, so Athena stopped following them."
        )

    def _fetch(self, url: str) -> tuple[int, httpx.Headers, bytes, bool]:
        try:
            with self._http.stream("GET", url) as response:
                chunks, size, truncated = [], 0, False
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > MAX_BODY_BYTES:
                        chunks.append(chunk[: MAX_BODY_BYTES - (size - len(chunk))])
                        truncated = True
                        break
                    chunks.append(chunk)
                return response.status_code, response.headers, b"".join(chunks), truncated
        except httpx.InvalidURL as exc:
            raise RequestError(f"That isn't a valid URL: {exc}") from exc
        except httpx.ConnectError as exc:
            raise RequestError(f"Couldn't connect: {exc}") from exc
        except httpx.TimeoutException as exc:
            raise RequestError("The server took too long to answer.") from exc
        except httpx.HTTPError as exc:
            raise RequestError(f"The request failed: {exc}") from exc

    @staticmethod
    def _page(url, status, headers, body, truncated, redirects, left=None) -> Page:
        cookies = tuple(headers.get_list("set-cookie"))
        return Page(url, status, headers, body, truncated, tuple(redirects), left, cookies)


def normalise_url(text: str) -> str:
    """Add http:// to a bare host, so 'challenge.ctf:8080' works."""
    text = text.strip()
    if "://" not in text:
        text = f"http://{text}"
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RequestError("Enter an http:// or https:// address.")
    return text
