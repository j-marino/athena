"""The public lookup: the only code in recon that touches the network.

It asks RIPEstat (`stat.ripe.net`, run by the RIPE NCC) what address this connection comes from,
and who owns that address. It also asks the system's resolver for the address's reverse DNS name.
It runs only when a person asks for it that time (`athena recon public`, or `p` on the Recon page
after saying yes), never in `athena recon` with no section and never in the background job.

The guards, in the same spirit as `tools/web/scope.py`:

- Only the hosts in `HOSTS` are contacted, over HTTPS on port 443. Every request is checked before
  it's sent, by an httpx event hook as well as before each step, and redirects are never followed
  by httpx itself: each step is checked here, and one leading anywhere else is refused.
- Short timeouts, a deadline for the whole lookup, and a size cap on every response.
- No cookies, no proxy or `.netrc` from the environment, and a plain User-Agent. A request sends
  only what the lookup needs: your address (which the connection reveals anyway) and its network.
- The answers are untrusted text. Addresses and prefixes are parsed with `ipaddress`, numbers are
  range-checked, and names go through `core.sanitize` and are cut short. Anything else is dropped.

Nothing here keeps what it learns. It returns plain data for `domains/recon/public.py` to judge.
"""

import ipaddress
import json
import queue
import re
import socket
import threading
import time
from collections.abc import Callable
from http.cookiejar import CookieJar, DefaultCookiePolicy

import httpx

from athena.core.sanitize import sanitize, strip_ansi
from athena.domains.recon.public import HOST

HOSTS = frozenset({HOST})
BASE = f"https://{HOST}/data"
# RIPEstat asks callers to name themselves, so it can tell tools apart. Nothing else identifies you.
SOURCEAPP = "athena"
USER_AGENT = "athena"
MAX_BYTES = 256 * 1024
MAX_REDIRECTS = 3
TIMEOUT = httpx.Timeout(8.0, connect=5.0)
DEADLINE_SECONDS = 30.0
DNS_SECONDS = 5.0
MAX_NAME = 200
# Binding to one family's "any" address makes the connection use that family, so one lookup can see
# both the IPv4 and the IPv6 address the internet sees.
FAMILIES = {"ipv4": "0.0.0.0", "ipv6": "::"}
_HOSTNAME = re.compile(r"(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9_-]{1,63}")


class Refused(Exception):
    """A request to somewhere not on the list. Nothing was sent."""


class Failed(Exception):
    """A request couldn't be made, or its answer couldn't be used."""


def allowed(url: httpx.URL | str) -> bool:
    """True only for HTTPS to a listed host, on the normal port, with no user name or password."""
    try:
        url = httpx.URL(str(url))
    except (httpx.InvalidURL, TypeError, ValueError):
        return False
    return (
        url.scheme == "https" and url.host in HOSTS and url.port in (None, 443) and not url.userinfo
    )


def check(url: httpx.URL | str) -> None:
    if not allowed(url):
        raise Refused(
            f"Athena only asks {', '.join(sorted(HOSTS))} over HTTPS, so it didn't contact "
            f"{_shown_host(url)}."
        )


def _shown_host(url: httpx.URL | str) -> str:
    try:
        host = httpx.URL(str(url)).host
    except (httpx.InvalidURL, TypeError, ValueError):
        host = ""
    return sanitize(strip_ansi(host))[:100] or "that address"


def _guard(request: httpx.Request) -> None:
    """Runs on every request httpx is about to send, whatever built it."""
    check(request.url)
    request.headers.pop("cookie", None)


def _no_cookies() -> CookieJar:
    return CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))


def _transport(family: str) -> httpx.BaseTransport:
    return httpx.HTTPTransport(local_address=FAMILIES[family], retries=0)


def client(transport: httpx.BaseTransport) -> httpx.Client:
    return httpx.Client(
        transport=transport,
        timeout=TIMEOUT,
        follow_redirects=False,
        trust_env=False,
        cookies=_no_cookies(),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        event_hooks={"request": [_guard]},
    )


def get(http: httpx.Client, call: str, deadline: float, **params: str) -> dict:
    """One RIPEstat data call. Returns its `data` object, or raises Failed or Refused."""
    url = httpx.URL(f"{BASE}/{call}/data.json", params={**params, "sourceapp": SOURCEAPP})
    for _ in range(MAX_REDIRECTS + 1):
        check(url)
        if time.monotonic() > deadline:
            raise Failed(f"{HOST} took too long overall, so Athena stopped asking.")
        status, location, body = _fetch(http, url)
        if 300 <= status < 400 and location is not None:
            try:
                url = url.join(location)
            except (httpx.InvalidURL, ValueError) as exc:
                raise Failed(f"{HOST} sent a redirect Athena couldn't read.") from exc
            continue
        if status != 200:
            raise Failed(f"{HOST} answered with HTTP {status}, so this couldn't be looked up.")
        return _data(body)
    raise Failed(f"{HOST} redirected more than {MAX_REDIRECTS} times, so Athena stopped.")


def _fetch(http: httpx.Client, url: httpx.URL) -> tuple[int, str | None, bytes]:
    try:
        with http.stream("GET", url) as response:
            location = response.headers.get("location")
            chunks, size = [], 0
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > MAX_BYTES:
                    raise Failed(f"{HOST}'s answer was larger than {MAX_BYTES // 1024} KB.")
                chunks.append(chunk)
            return response.status_code, location, b"".join(chunks)
    except httpx.TimeoutException as exc:
        raise Failed(f"{HOST} took too long to answer.") from exc
    except httpx.ConnectError as exc:
        raise Failed(f"Couldn't connect to {HOST}. {_reason(exc)}") from exc
    except httpx.HTTPError as exc:
        raise Failed(f"The request to {HOST} failed. {_reason(exc)}") from exc


def _reason(exc: Exception) -> str:
    text = sanitize(strip_ansi(str(exc))).strip()[:200]
    return f"({text})" if text else ""


def _data(body: bytes) -> dict:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise Failed(f"{HOST}'s answer wasn't the JSON Athena expected.") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("data"), dict):
        raise Failed(f"{HOST}'s answer didn't have the shape Athena expected.")
    if parsed.get("status", "ok") != "ok":
        raise Failed(f"{HOST} said the lookup didn't work.")
    return parsed["data"]


def _address(value: object, version: int) -> str:
    try:
        address = ipaddress.ip_address(str(value).strip()) if isinstance(value, str) else None
    except ValueError:
        address = None
    if address is None:
        raise Failed(f"{HOST} didn't send back a valid address.")
    if address.version != version:
        raise Failed(f"This connection doesn't use IPv{version}: {HOST} saw another kind.")
    return str(address)


def _prefix(value: object, address: str) -> str:
    try:
        network = ipaddress.ip_network(value, strict=False) if isinstance(value, str) else None
    except ValueError:
        network = None
    if network is None or ipaddress.ip_address(address) not in network:
        return ""
    return str(network)


def _asn(value: object) -> int | None:
    if isinstance(value, str) and value.upper().removeprefix("AS").isdigit():
        value = int(value.upper().removeprefix("AS"))
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2**32:
        return value
    return None


def _text(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(sanitize(strip_ansi(value)).split())[:MAX_NAME]


def owner(http: httpx.Client, address: str, deadline: float) -> dict:
    """The network an address is in, and who announces it. Plain data, every field checked."""
    info = get(http, "network-info", deadline, resource=address)
    prefix = _prefix(info.get("prefix"), address)
    if not prefix:
        raise Failed(f"{HOST} didn't say which network the address is in.")
    asns = [n for n in (_asn(item) for item in _list(info.get("asns"))) if n is not None]
    overview = get(http, "prefix-overview", deadline, resource=prefix)
    holders = {}
    for item in _list(overview.get("asns")):
        number = _asn(item.get("asn")) if isinstance(item, dict) else None
        if number is not None:
            holders[number] = _text(item.get("holder"))
    for number in asns:
        holders.setdefault(number, "")
    block = overview.get("block")
    return {
        "prefix": prefix,
        "asns": [{"asn": n, "holder": holders[n]} for n in sorted(holders)[:10]],
        "announced": overview.get("announced") is True,
        "block": _text(block.get("desc")) if isinstance(block, dict) else "",
    }


def _list(value: object) -> list:
    return value[:50] if isinstance(value, list) else []


def reverse_dns(address: str, seconds: float = DNS_SECONDS) -> dict:
    """The address's reverse DNS name, from the system resolver, which asks your DNS server.

    The resolver has no timeout of its own, so it runs in a daemon thread that's left to finish on
    its own if it's slow. It holds nothing and ends when the resolver gives up.
    """
    answer: queue.Queue = queue.Queue(maxsize=1)

    def ask() -> None:
        try:
            name, _port = socket.getnameinfo((address, 0), socket.NI_NAMEREQD)
            answer.put(("ok", name))
        except socket.gaierror as exc:
            none = exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5))
            answer.put(("none", "") if none else ("failed", "The resolver couldn't answer."))
        except OSError:
            answer.put(("failed", "The resolver couldn't answer."))

    threading.Thread(target=ask, daemon=True, name="athena-reverse-dns").start()
    try:
        status, value = answer.get(timeout=seconds)
    except queue.Empty:
        return {"status": "failed", "reason": "Your DNS server took too long to answer."}
    if status == "ok":
        name = value.casefold().rstrip(".")
        if not _HOSTNAME.fullmatch(name) or name == address:
            return {"status": "failed", "reason": "The name your DNS server gave isn't valid."}
        return {"status": "ok", "name": name}
    if status == "none":
        return {"status": "none"}
    return {"status": "failed", "reason": value}


def lookup(
    transports: dict[str, httpx.BaseTransport] | None = None,
    reverse: Callable[[str], dict] = reverse_dns,
) -> dict:
    """Ask what this connection looks like from outside, over IPv4 and over IPv6.

    `transports` is for tests, which pass `httpx.MockTransport`s so nothing is ever sent.
    """
    deadline = time.monotonic() + DEADLINE_SECONDS
    sent: list[str] = []
    families: dict[str, dict] = {}
    for family, version in (("ipv4", 4), ("ipv6", 6)):
        transport = (transports or {}).get(family) or _transport(family)
        with client(transport) as http:
            http.event_hooks["request"].append(lambda request: sent.append(_shown(request)))
            families[family] = _one(http, version, deadline, reverse)
    return {"host": HOST, "families": families, "sent": sent}


def _one(http: httpx.Client, version: int, deadline: float, reverse: Callable) -> dict:
    try:
        address = _address(get(http, "whats-my-ip", deadline).get("ip"), version)
    except (Failed, Refused) as exc:
        return {"status": "failed", "reason": str(exc)}
    found: dict = {"status": "ok", "address": address}
    try:
        found["owner"] = {"status": "ok", **owner(http, address, deadline)}
    except (Failed, Refused) as exc:
        found["owner"] = {"status": "failed", "reason": str(exc)}
    found["reverse"] = reverse(address)
    return found


def _shown(request: httpx.Request) -> str:
    """What one request asked, for the report: the data call and its resource."""
    call = request.url.path.removeprefix("/data/").removesuffix("/data.json")
    resource = request.url.params.get("resource")
    return f"{_text(call)}({_text(resource)})" if resource else _text(call)
