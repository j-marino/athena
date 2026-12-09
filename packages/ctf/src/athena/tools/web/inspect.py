"""Reads a web page and a few well-known files, for the clues CTF web challenges usually hide.

It makes a handful of ordinary GET requests, all to hosts in your scope: the page, robots.txt,
sitemap.xml, .git/HEAD, security.txt, and up to a few of the page's own scripts. It never sends
attacks or form data.
"""

import base64
import binascii
import json
import re
import shlex
import threading
from collections.abc import Iterator
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from athena.core.findings import Finding
from athena.core.sanitize import sanitize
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
MAX_SCRIPTS = 5
MAX_ITEMS = 15
MAX_COMMENT = 400
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via")
_SECURITY_HEADERS = {
    "content-security-policy": "limits where scripts can load from, which stops many XSS attacks",
    "x-frame-options": "stops the page being framed by another site",
    "strict-transport-security": "makes browsers always use HTTPS",
}
_DEBUG_MARKERS = (
    (b"Traceback (most recent call last)", "A Python traceback"),
    (b"Werkzeug Debugger", "The Werkzeug debugger"),
    (b"Whoops! There was an error", "A Laravel error page"),
    (b"<b>Fatal error</b>", "A PHP fatal error"),
    (b"<b>Warning</b>:", "A PHP warning"),
    (b"SQL syntax", "A database error"),
    (b"phpinfo()", "phpinfo() output"),
)


class InspectError(Exception):
    """The page couldn't be inspected."""


def inspect_url(
    url: str,
    flag_prefix: str = "",
    stop: threading.Event | None = None,
    insecure: bool = False,
    rate: float = DEFAULT_RATE,
) -> Iterator[Finding]:
    try:
        url = normalise_url(url)
    except RequestError as exc:
        raise InspectError(str(exc)) from exc
    with Client(RateLimiter(rate), insecure) as client:
        try:
            page = client.get(url, stop=stop)
        except RequestError as exc:
            raise InspectError(str(exc)) from exc
        yield from _page_findings(page, flag_prefix)
        parser = _parse(page)
        yield from _html_findings(page, parser, flag_prefix)
        for check in (_robots, _sitemap, _git, _security_txt):
            if stop is not None and stop.is_set():
                return
            try:
                yield from check(client, page.url, flag_prefix, stop)
            except RequestError:
                continue
        yield from _scripts(client, page, parser, flag_prefix, stop)


def _curl(url: str, *options: str) -> str:
    return " ".join(["curl", *options, shlex.quote(url)])


def _finding(
    path: str, kind: str, title: str, detail: str = "", *commands: str, rule: str = ""
) -> Finding:
    return Finding(
        sanitize(path), kind, CATEGORY, sanitize(title), sanitize(detail), commands, rule=rule
    )


def _path_of(url: str) -> str:
    parts = urlsplit(url)
    return parts.path + (f"?{parts.query}" if parts.query else "") or "/"


def _flags(page_path: str, data: bytes, prefix: str, where: str) -> Iterator[Finding]:
    for hit in find_flags(data, prefix, try_xor=False):
        yield _finding(
            page_path, "flag", hit.value, f"Found in {where}, as {hit.how}. Check it first."
        )


def _page_findings(page: Page, prefix: str) -> Iterator[Finding]:
    path = _path_of(page.url)
    lines = [
        f"HTTP {page.status}, {page.content_type or 'no content type'}, {len(page.body)} bytes."
    ]
    for status, target in page.redirects:
        lines.append(f"Redirected ({status}) to {target}")
    if page.truncated:
        lines.append("Only the first 2 MB was read.")
    yield _finding(
        path,
        "tip",
        f"About this page: HTTP {page.status}",
        "\n".join(lines) + "\nSee every header yourself with curl -i, or in your browser's "
        "developer tools (F12, Network tab).",
        _curl(page.url, "-i"),
    )
    if page.left_scope:
        yield _finding(
            path,
            "warning",
            "It redirects outside your scope",
            f"It points to {page.left_scope}, which Athena didn't follow. Add that host to your "
            "scope only if you're allowed to test it.",
        )
    headers = "\n".join(f"{name}: {value}" for name, value in page.headers.items())
    yield from _flags(path, headers.encode("utf-8", "replace"), prefix, "the response headers")
    for name in _TECH_HEADERS:
        value = page.headers.get(name)
        if value:
            yield _finding(
                path,
                "clue",
                f"The server says it runs {value}",
                f"From the {name} header. A version number is worth searching for known "
                "vulnerabilities, like '<name> <version> CVE' or with searchsploit.",
                f"searchsploit {shlex.quote(value.split()[0])}",
            )
    for name, value in page.headers.items():
        if name.startswith("x-") and name not in _TECH_HEADERS and name not in _SECURITY_HEADERS:
            yield _finding(
                path,
                "clue",
                f"Custom header {name}",
                f"{name}: {value}\nHeaders starting with X- are added by the application, so "
                "they're worth a look.",
            )
    missing = [name for name in _SECURITY_HEADERS if name not in page.headers]
    if missing and page.content_type == "text/html":
        reasons = "\n".join(f"- {name}: {_SECURITY_HEADERS[name]}" for name in missing)
        yield _finding(
            path,
            "tip",
            f"Missing {len(missing)} security headers",
            "These aren't vulnerabilities on their own, but they hint at what may work:\n"
            + reasons,
        )
    for raw in page.cookies:
        yield from _cookie(path, raw, page.url)


def _cookie(path: str, raw: str, url: str) -> Iterator[Finding]:
    name, _, rest = raw.partition("=")
    value = rest.split(";", 1)[0].strip().strip('"')
    attributes = rest.casefold()
    flags = [flag for flag in ("httponly", "secure", "samesite") if flag not in attributes]
    notes = []
    if "httponly" in flags:
        notes.append("JavaScript can read it (no HttpOnly), so XSS could steal it.")
    if "secure" in flags and url.startswith("https"):
        notes.append("It can be sent over plain HTTP (no Secure).")
    decoded = _decode_cookie(value)
    if decoded:
        notes.append(decoded)
    kind = "clue" if decoded else "tip"
    yield _finding(
        path,
        kind,
        f"Cookie {name.strip()}",
        f"Value: {value[:200]}\n"
        + "\n".join(notes)
        + "\nTry changing it in your browser's developer tools (F12, Storage) and reloading.",
        rule="ctf.web.cookie",
    )


def _decode_cookie(value: str) -> str:
    match = _JWT.fullmatch(value)
    if match:
        header, payload = (_b64_json(part) for part in value.split(".")[:2])
        if header is not None:
            algorithm = header.get("alg", "?")
            hint = {
                "none": "The algorithm is none, so the signature isn't checked at all.",
                "HS256": "It's signed with a shared secret, which may be weak enough to crack "
                "(hashcat -m 16500, or jwt_tool).",
            }.get(algorithm, "")
            return (
                f"It's a JWT. Header: {json.dumps(header)}\nPayload: {json.dumps(payload)}\n{hint}"
            ).strip()
    decoded = _b64_text(value)
    if decoded:
        if decoded.startswith(("a:", "O:", "s:", "i:", "b:")):
            return (
                f"It's base64 of PHP serialized data: {decoded[:200]}\n"
                "PHP object injection may work."
            )
        return f"It's base64. Decoded: {decoded[:200]}"
    if value.startswith(("gASV", "gAJ", "gAN")):
        return "It looks like a base64 Python pickle, which can run code when loaded."
    return ""


def _b64_json(part: str) -> dict | None:
    try:
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, binascii.Error):
        return None
    return data if isinstance(data, dict) else None


def _b64_text(value: str) -> str:
    if len(value) < 8 or not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", value):
        return ""
    try:
        data = base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4))
        text = data.decode("utf-8")
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return ""
    printable = sum(char.isprintable() for char in text)
    return text if text and printable / len(text) > 0.9 else ""


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.comments: list[str] = []
        self.hidden: list[tuple[str, str]] = []
        self.forms: list[dict] = []
        self.scripts: list[str] = []
        self.links: list[str] = []
        self.generator = ""
        self.title = ""
        self._in_title = False

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.comments.append(data.strip())

    def handle_starttag(self, tag: str, attrs) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "input":
            if values.get("type", "").casefold() == "hidden":
                self.hidden.append((values.get("name", "?"), values.get("value", "")))
            if self.forms:
                self.forms[-1]["inputs"].append(
                    f"{values.get('name', '?')} ({values.get('type', 'text')})"
                )
        elif tag == "form":
            self.forms.append(
                {
                    "method": values.get("method", "get").upper(),
                    "action": values.get("action", ""),
                    "inputs": [],
                }
            )
        elif tag == "script" and values.get("src"):
            self.scripts.append(values["src"])
        elif tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "meta" and values.get("name", "").casefold() == "generator":
            self.generator = values.get("content", "")
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


def _parse(page: Page) -> _Parser:
    parser = _Parser()
    if "html" in page.content_type or page.text.lstrip()[:15].casefold().startswith("<!doctype"):
        try:
            parser.feed(page.text)
        except (ValueError, AssertionError):
            pass
    return parser


def _html_findings(page: Page, parser: _Parser, prefix: str) -> Iterator[Finding]:
    path = _path_of(page.url)
    yield from _flags(path, page.body, prefix, "the page")
    for marker, label in _DEBUG_MARKERS:
        if marker in page.body:
            yield _finding(
                path,
                "clue",
                f"{label} is shown",
                "Error and debug output can reveal source code, file paths, versions and "
                "secrets. Read it closely.",
            )
    for comment in parser.comments[:MAX_ITEMS]:
        yield _finding(
            path,
            "clue",
            f"HTML comment: {comment[:60]}",
            f"<!-- {comment[:MAX_COMMENT]} -->\nDevelopers often leave notes, old links or "
            "credentials in comments. View the page source (Ctrl+U) to see them in context.",
            rule="ctf.web.html_comment",
        )
    for name, value in parser.hidden[:MAX_ITEMS]:
        yield _finding(
            path,
            "clue",
            f"Hidden form field {name}",
            f"value={value[:200]!r}\nHidden fields are sent with the form and are easy to "
            "change, for example a price, a role or an admin flag.",
            rule="ctf.web.hidden_field",
        )
    for form in parser.forms[:MAX_ITEMS]:
        inputs = ", ".join(form["inputs"]) or "no inputs"
        target = urljoin(page.url, form["action"]) if form["action"] else page.url
        login = any("password" in item for item in form["inputs"])
        detail = f"{form['method']} to {target}\nInputs: {inputs}"
        if login:
            detail += (
                "\nIt's a login form. Try default credentials, then SQL injection like ' OR 1=1-- "
                "in the username, and look at how errors differ."
            )
        yield _finding(path, "tip", "Login form" if login else f"Form ({form['method']})", detail)
    if parser.generator:
        yield _finding(
            path,
            "clue",
            f"Made with {parser.generator}",
            "From the page's generator tag. Search for known vulnerabilities in this version, "
            "and for its default admin paths.",
        )
    same_host = sorted(
        {
            _path_of(urljoin(page.url, link))
            for link in parser.links
            if urlsplit(urljoin(page.url, link)).hostname == urlsplit(page.url).hostname
        }
    )
    if same_host:
        listed = "\n".join(same_host[:40])
        yield _finding(
            path,
            "tip",
            f"Links to {len(same_host)} pages on this site",
            f"{listed}\nVisit them, and look for numbered or named pages you could change, "
            "like ?id=1 or /user/2.",
        )


def _robots(client: Client, base: str, prefix: str, stop) -> Iterator[Finding]:
    url = urljoin(base, "/robots.txt")
    page = client.get(url, follow=False, stop=stop)
    if page.status != 200 or "html" in page.content_type:
        return
    paths = [
        line.split(":", 1)[1].strip()
        for line in page.text.splitlines()
        if line.casefold().startswith(("disallow:", "allow:")) and line.split(":", 1)[1].strip()
    ]
    yield from _flags("/robots.txt", page.body, prefix, "robots.txt")
    if paths:
        yield _finding(
            "/robots.txt",
            "clue",
            f"robots.txt lists {len(paths)} paths",
            "\n".join(paths[:40]) + "\nrobots.txt asks search engines to skip these, which "
            "often points straight at something hidden. Visit each one.",
            *(_curl(urljoin(base, item), "-i") for item in paths[:5]),
            rule="ctf.web.robots",
        )


def _sitemap(client: Client, base: str, prefix: str, stop) -> Iterator[Finding]:
    url = urljoin(base, "/sitemap.xml")
    page = client.get(url, follow=False, stop=stop)
    if page.status != 200 or "<urlset" not in page.text and "<sitemapindex" not in page.text:
        return
    locations = re.findall(r"<loc>\s*([^<]+?)\s*</loc>", page.text)
    yield from _flags("/sitemap.xml", page.body, prefix, "sitemap.xml")
    yield _finding(
        "/sitemap.xml",
        "clue",
        f"sitemap.xml lists {len(locations)} pages",
        "\n".join(locations[:40]) + "\nA sitemap can list pages that nothing links to.",
        _curl(url),
        rule="ctf.web.sitemap",
    )


def _git(client: Client, base: str, prefix: str, stop) -> Iterator[Finding]:
    url = urljoin(base, "/.git/HEAD")
    page = client.get(url, follow=False, stop=stop)
    if page.status == 200 and page.text.startswith("ref: "):
        yield _finding(
            "/.git/HEAD",
            "clue",
            "The site exposes its .git folder",
            f"{page.text.strip()}\nThe whole source code and its history can often be "
            "downloaded, including deleted secrets. git-dumper does this for you.",
            f"git-dumper {shlex.quote(urljoin(base, '/.git/'))} site-source",
            rule="ctf.web.git_exposed",
        )


def _security_txt(client: Client, base: str, prefix: str, stop) -> Iterator[Finding]:
    url = urljoin(base, "/.well-known/security.txt")
    page = client.get(url, follow=False, stop=stop)
    if page.status == 200 and "contact:" in page.text.casefold():
        yield from _flags("/.well-known/security.txt", page.body, prefix, "security.txt")
        yield _finding(
            "/.well-known/security.txt",
            "tip",
            "security.txt",
            page.text[:600] + "\nIt says who to contact about security, and sometimes more.",
        )


def _scripts(client: Client, page: Page, parser: _Parser, prefix: str, stop) -> Iterator[Finding]:
    host = urlsplit(page.url).hostname
    scripts = [
        urljoin(page.url, src)
        for src in parser.scripts
        if urlsplit(urljoin(page.url, src)).hostname == host
    ][:MAX_SCRIPTS]
    for url in scripts:
        if stop is not None and stop.is_set():
            return
        try:
            script = client.get(url, follow=False, stop=stop)
        except RequestError:
            continue
        path = _path_of(url)
        yield from _flags(path, script.body, prefix, "a script")
        endpoints = sorted(
            set(re.findall(r"""["'](/(?:api|admin|internal|debug)[^"'\s]*)["']""", script.text))
        )
        secrets = re.findall(
            r"""(?i)(api[_-]?key|secret|token|password)["']?\s*[:=]\s*["']([^"']{4,})["']""",
            script.text,
        )
        if endpoints:
            yield _finding(
                path,
                "clue",
                f"The script mentions {len(endpoints)} interesting paths",
                "\n".join(endpoints[:30]) + "\nAPI and admin paths in JavaScript are often "
                "reachable directly, without the page that uses them.",
                *(_curl(urljoin(page.url, item), "-i") for item in endpoints[:3]),
            )
        for name, value in secrets[:5]:
            yield _finding(
                path,
                "clue",
                f"Possible {name} in a script",
                f"{name} = {value[:120]!r}\nAnything in JavaScript is visible to everyone.",
            )
        if "sourceMappingURL" in script.text:
            yield _finding(
                path,
                "tip",
                "The script has a source map",
                "A source map can rebuild the original, unminified source, comments included. "
                "Open the .map file, or use your browser's developer tools (Sources tab).",
            )
