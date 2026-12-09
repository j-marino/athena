"""Finds hidden pages by asking for each path in a wordlist, like gobuster or ffuf.

Every request goes to a host in your scope, rate limited. Before starting it asks for two random
paths, to learn what this server's "not found" looks like, since many answer 200 for everything.
"""

import secrets
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

from athena.core.findings import Finding
from athena.core.sanitize import sanitize
from athena.domains.ctf import wordlists
from athena.domains.ctf.flags import find_flags
from athena.tools.web.client import (
    DEFAULT_RATE,
    Client,
    Page,
    RateLimiter,
    RequestError,
    normalise_url,
)

CATEGORY = "web"
DEFAULT_THREADS = 8
MAX_THREADS = 32
MAX_REQUESTS = 250_000
INTERESTING = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500}


class DiscoverError(Exception):
    """Discovery can't start."""


@dataclass(frozen=True)
class Baseline:
    """What this server sends for a page that doesn't exist."""

    status: int
    length: int  # With the requested path taken out, since not-found pages often repeat it.
    tolerance: int  # How much two not-found pages differed, plus a little.

    def matches(self, page: Page, path: str) -> bool:
        if page.status != self.status:
            return False
        return abs(_length_without(page.body, path) - self.length) <= self.tolerance


def _length_without(body: bytes, path: str) -> int:
    for form in {path, quote(path, safe="/._-~%?=&")}:
        body = body.replace(form.encode("utf-8", "replace"), b"")
    return len(body)


def folder_of(url: str) -> str:
    """The folder to search in: http://x/app/ for http://x/app, http://x/app/ or .../app/a.php."""
    parts = urlsplit(url)
    path = parts.path or "/"
    last = path.rsplit("/", 1)[-1]
    if "." in last:
        path = path[: -len(last)]
    elif not path.endswith("/"):
        path += "/"
    return parts._replace(path=path, query="", fragment="").geturl()


def wordlist_for(name: str | None) -> Path:
    """A wordlist by file path, by catalogue name, or the chosen web-content list."""
    if name:
        path = Path(name).expanduser()
        if path.is_file():
            return path
        for item in wordlists.installed():
            if item.name == name or item.path.name in (name, f"{name}.txt"):
                return item.path
        raise DiscoverError(
            f"There's no wordlist {name!r}. Try 'athena wordlists get {name}', or give a path."
        )
    chosen = wordlists.chosen("web-content")
    if chosen is None:
        raise DiscoverError(
            "There's no web-content wordlist yet. Get one with 'athena wordlists get web-common', "
            "or on the Wordlists page."
        )
    return chosen


def paths_from(wordlist: Path, extensions: list[str]) -> list[str]:
    words: list[str] = []
    seen: set[str] = set()
    try:
        with open(wordlist, encoding="utf-8", errors="replace") as lines:
            for line in lines:
                word = line.strip().lstrip("/")
                if not word or word.startswith("#"):
                    continue
                for extension in ["", *extensions]:
                    candidate = word + extension
                    if candidate not in seen:
                        seen.add(candidate)
                        words.append(candidate)
                if len(words) > MAX_REQUESTS:
                    raise DiscoverError(
                        f"That would be more than {MAX_REQUESTS:,} requests. Use a smaller list "
                        "or fewer extensions."
                    )
    except OSError as exc:
        raise DiscoverError(f"Couldn't read {wordlist}: {exc}") from exc
    return words


def discover(
    url: str,
    wordlist: str | None = None,
    extensions: list[str] | None = None,
    stop: threading.Event | None = None,
    insecure: bool = False,
    rate: float = DEFAULT_RATE,
    threads: int = DEFAULT_THREADS,
    flag_prefix: str = "",
    progress: Callable[[int, int], None] | None = None,
) -> Iterator[Finding]:
    """Yield a finding for each path that seems to exist."""
    stop = stop or threading.Event()
    try:
        base = normalise_url(url)
    except RequestError as exc:
        raise DiscoverError(str(exc)) from exc
    base = folder_of(base)
    extensions = [ext if ext.startswith(".") else f".{ext}" for ext in (extensions or []) if ext]
    source = wordlist_for(wordlist)
    paths = paths_from(source, extensions)
    limiter = RateLimiter(rate)
    local = threading.local()
    clients: list[Client] = []
    lock = threading.Lock()

    def client() -> Client:
        if not hasattr(local, "client"):
            local.client = Client(limiter, insecure)
            with lock:
                clients.append(local.client)
        return local.client

    def fetch(path: str) -> tuple[str, Page | None, str]:
        try:
            return path, client().get(urljoin(base, quote(path, safe="/._-~%?=&")), False, stop), ""
        except RequestError as exc:
            return path, None, str(exc)

    try:
        baseline = _baseline(client(), base, stop)
        yield Finding(
            "",
            "tip",
            CATEGORY,
            f"Trying {len(paths):,} paths from {source.name}",
            f"At {rate:g} requests a second, this takes about {_duration(len(paths) / rate)}. "
            f"Pages that look like this server's not-found page (HTTP {baseline.status}, about "
            f"{baseline.length} bytes) are left out. Press x to stop.",
        )
        done = errors = 0
        workers = max(1, min(threads, MAX_THREADS))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="discover") as pool:
            pending = set()
            queue = iter(paths)
            while True:
                while len(pending) < workers * 2 and not stop.is_set():
                    path = next(queue, None)
                    if path is None:
                        break
                    pending.add(pool.submit(fetch, path))
                if not pending:
                    break
                finished, pending = wait(pending, return_when=FIRST_COMPLETED)
                for future in finished:
                    path, page, error = future.result()
                    done += 1
                    if error:
                        errors += 1
                    elif page is not None and page.status in INTERESTING:
                        if not baseline.matches(page, path):
                            yield from _found(base, path, page, flag_prefix)
                if progress:
                    progress(done, len(paths))
                if stop.is_set():
                    for future in pending:
                        future.cancel()
                    break
        if errors:
            yield Finding(
                "",
                "warning",
                CATEGORY,
                f"{errors} requests failed",
                "The server may be rate limiting or dropping connections. Try a lower rate.",
            )
    finally:
        for item in clients:
            item.__exit__()


def _baseline(client: Client, base: str, stop) -> Baseline:
    samples = []
    for _ in range(2):
        path = f"athena-{secrets.token_hex(8)}"
        try:
            page = client.get(urljoin(base, path), False, stop)
        except RequestError as exc:
            raise DiscoverError(f"Couldn't reach the site: {exc}") from exc
        samples.append(_length_without(page.body, path))
    return Baseline(page.status, samples[0], abs(samples[0] - samples[1]) + 4)


def _found(base: str, path: str, page: Page, prefix: str) -> Iterator[Finding]:
    shown = "/" + path
    url = urljoin(base, path)
    detail = [f"HTTP {page.status}, {len(page.body)} bytes."]
    location = page.headers.get("location")
    if location:
        detail.append(f"It redirects to {location}.")
    meaning = {
        401: "It exists, but asks for a login.",
        403: "It exists, but access is forbidden. Try other methods, a trailing slash, or "
        "headers like X-Forwarded-For: 127.0.0.1.",
        405: "It exists, but not for GET. Try POST.",
        500: "It made the server fail, which can mean it's reading your input.",
    }.get(page.status)
    if meaning:
        detail.append(meaning)
    kind = "clue" if page.status in (200, 401, 403, 500) else "tip"
    yield Finding(
        sanitize(shown),
        kind,
        CATEGORY,
        sanitize(f"{shown} ({page.status})"),
        sanitize(" ".join(detail)),
        (f"curl -i {url}",),
    )
    for hit in find_flags(page.body, prefix, try_xor=False):
        yield Finding(
            sanitize(shown),
            "flag",
            CATEGORY,
            sanitize(hit.value),
            f"Found in {shown}, as {hit.how}.",
        )


def _duration(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.0f} seconds"
    if seconds < 5400:
        return f"{seconds / 60:.0f} minutes"
    return f"{seconds / 3600:.1f} hours"
