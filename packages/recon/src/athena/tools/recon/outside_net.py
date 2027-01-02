"""`athena recon here --outside`: the walk. The only recon file that opens sockets for `here`.

It runs only when a person asks with `--outside`, or an agent spends the `outside` grant. It sends a
few small requests, one attempt each, to the fixed hosts in `domains/recon/outside.py`, and to the
system's resolver for two names that can't exist. Nothing is saved.

The guards, as in `tools/recon/public.py`:

- Every host is checked against `outside.HOSTS` before it's used, and the walk stops at once for one
  that isn't on the list.
- A deadline for the whole walk, a short timeout for each step, and a size cap on each answer.
- One attempt each, no redirects followed, no cookies kept, no proxy or `.netrc` from the
  environment, and a plain User-Agent. Nothing about this machine or its user is sent: only the
  fixed host names, and the two made-up names, which are random and are never contacted.
- Answers are untrusted. Addresses are parsed with `ipaddress`, the Date header is read with
  `email.utils`, and names go through `core.sanitize` in `domains/recon/outside.py`.

The sends sit behind `Net`, so a test can give fakes and nothing real is ever used.
"""

import json
import queue
import secrets
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable

import httpx

from athena.domains.recon import outside as judging

USER_AGENT = "athena"
TIMEOUT = 5.0  # Seconds for one step. Each step also has the walk's deadline on top.
MAX_BODY = 4096
DNS_PORT = 53
HTTPS_PORT = 443
HTTP_PORT = 80
# The two socket options that set the Don't Fragment bit and ignore the path size this machine has
# learnt. From linux/in.h: IP_MTU_DISCOVER = 10, IP_PMTUDISC_PROBE = 3. Python's socket module has
# neither name, so they're given by number. Probe mode needs no root.
IP_MTU_DISCOVER = 10
IP_PMTUDISC_PROBE = 3
PATH_WAIT = 3.0  # Seconds to wait for each path size query's answer.
LOCAL = {4: "0.0.0.0", 6: "::"}  # Binding to one family's "any" address makes it use that family.
FAMILY = {4: socket.AF_INET, 6: socket.AF_INET6}
DOH_URL = f"https://{judging.DOH_HOST}/dns-query"
# getaddrinfo gives these when the name has no such record, or doesn't exist at all.
_NONE = frozenset({socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)})


class Refused(Exception):
    """A request to a host that isn't on the list. Nothing was sent."""


def check(host: str) -> None:
    """Only a listed host may be contacted. The made-up names are looked up, never contacted."""
    if host not in judging.HOSTS:
        raise Refused(f"{host} isn't on the list of hosts Athena contacts.")


def check_lookup(name: str) -> None:
    """A name the system's resolver may be asked for: a listed host, or one of the made-up names."""
    if name in judging.HOSTS or judging.made_up(name):
        return
    raise Refused(f"{name} isn't a name Athena looks up.")


def _reason(exc: BaseException) -> str:
    """A short, plain reason from an error. The system's text, cut short and cleaned."""
    text = getattr(exc, "strerror", None) or type(exc).__name__
    return " ".join(str(text).split())[:120]


def budget(deadline: float) -> float | None:
    """Seconds one step may take, or None once the whole walk is out of time."""
    left = deadline - time.monotonic()
    return min(TIMEOUT, left) if left > 0.05 else None


class Net:
    """Each send the walk makes. Tests pass their own, and never use this one."""

    def resolve(self, host: str, family: int, seconds: float) -> tuple[str, str, list]:
        """(status, reason, [(address, sockaddr)]). `family` may be AF_UNSPEC."""
        check_lookup(host)
        answer: queue.Queue = queue.Queue(maxsize=1)

        def ask() -> None:
            try:
                answer.put(("ok", socket.getaddrinfo(host, HTTPS_PORT, family, socket.SOCK_STREAM)))
            except socket.gaierror as exc:
                answer.put(("none", exc) if exc.errno in _NONE else ("failed", exc))
            except OSError as exc:
                answer.put(("failed", exc))

        # getaddrinfo has no timeout of its own, so it runs in a daemon thread, as in public.py.
        threading.Thread(target=ask, daemon=True, name="athena-outside-dns").start()
        try:
            status, value = answer.get(timeout=seconds)
        except queue.Empty:
            return "failed", "Your resolver took too long to answer.", []
        if status != "ok":
            text = (
                "Your resolver says this name doesn't exist."
                if status == "none"
                else ("Your resolver didn't answer: " + _reason(value))
            )
            return status, text, []
        found: dict[str, tuple] = {}
        for info_family, _type, _proto, _name, sockaddr in value:
            if info_family in (socket.AF_INET, socket.AF_INET6):
                found.setdefault(sockaddr[0], sockaddr)
        return "ok", "", list(found.items())

    def connect(self, sockaddr: tuple, family: int, seconds: float) -> socket.socket:
        """One TCP connection, to port 443 of that address. Raises OSError if it fails."""
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(seconds)
            sock.connect(sockaddr)
        except OSError:
            sock.close()
            raise
        return sock

    def tls(self, sock: socket.socket, host: str, seconds: float) -> dict:
        """Verify the certificate chain against the system's trust store, and read its issuer."""
        check(host)
        context = ssl.create_default_context()
        sock.settimeout(seconds)
        try:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return {"status": "ok", "issuer": _issuer(tls.getpeercert())}
        except ssl.SSLCertVerificationError as exc:
            return {"status": "verify", "reason": _reason(exc)}
        except (ssl.SSLError, OSError) as exc:
            return {"status": "failed", "reason": _reason(exc)}
        finally:
            sock.close()

    def http(self, family: int, url: str, seconds: float, clock: Callable[[], float]) -> dict:
        """One plain HTTP GET. No redirects, no cookies, and no proxy from the environment."""
        check(httpx.URL(url).host)
        transport = httpx.HTTPTransport(local_address=LOCAL[family], retries=0)
        client = httpx.Client(
            transport=transport,
            timeout=seconds,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )
        try:
            with client, client.stream("GET", url) as response:
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > MAX_BODY:
                        break
                date = response.headers.get("date", "")
                return {
                    "status": "ok",
                    "code": response.status_code,
                    "redirect": 300 <= response.status_code < 400,
                    "empty": len(body) == 0,
                    "date": date[:64],
                    "local": clock(),
                }
        except httpx.TimeoutException:
            return {"status": "failed", "reason": "The request timed out."}
        except (httpx.HTTPError, OSError) as exc:
            return {"status": "failed", "reason": _reason(exc)}

    def doh(self, family: int, name: str, rrtype: str, seconds: float) -> dict:
        """One DNS-over-HTTPS question, in JSON form, to the fixed resolver."""
        check(judging.DOH_HOST)
        transport = httpx.HTTPTransport(
            local_address=LOCAL[family], retries=0, verify=ssl.create_default_context()
        )
        client = httpx.Client(
            transport=transport,
            timeout=seconds,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": USER_AGENT, "Accept": "application/dns-json"},
        )
        try:
            with client:
                response = client.get(DOH_URL, params={"name": name, "type": rrtype})
        except httpx.TimeoutException:
            return {"status": "failed", "reason": "The resolver took too long to answer."}
        except (httpx.HTTPError, OSError) as exc:
            return {"status": "failed", "reason": _reason(exc)}
        if response.status_code != 200 or len(response.content) > MAX_BODY * 16:
            return {
                "status": "failed",
                "reason": f"The resolver answered HTTP {response.status_code}.",
            }
        return _doh_answer(response.content, rrtype)

    def udp(self, size: int, seconds: float) -> bool | None:
        """Send one padded DNS query over IPv4, with Don't Fragment set. True if it got an answer.

        False means no answer in time. None means it couldn't be sent at all.
        """
        check(judging.RESOLVER_V4)
        ident = secrets.randbits(16)
        query = _query(judging.WALK_HOST, size, ident)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        except OSError:
            return None
        try:
            sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)
            sock.settimeout(seconds)
            sock.connect((judging.RESOLVER_V4, DNS_PORT))
            sock.send(query)
            reply = sock.recv(4096)
        except TimeoutError:
            return False
        except OSError:
            return None
        finally:
            sock.close()
        return reply[:2] == query[:2]


def made_up_name(suffix: str) -> str:
    """A random name under `suffix`, so no cache can answer it. It's looked up, never contacted."""
    return f"athena-{secrets.token_hex(6)}.{suffix}"


def _issuer(cert: dict) -> str:
    """The issuer's organisation name, or "" if the certificate doesn't give one."""
    for part in cert.get("issuer", ()) if isinstance(cert, dict) else ():
        for key, value in part:
            if key == "organizationName" and isinstance(value, str):
                return value[:120]
    return ""


def _doh_answer(body: bytes, rrtype: str) -> dict:
    """Addresses from a DNS-over-HTTPS JSON answer, checked. Anything odd is a failure.

    The JSON form has no RFC of its own (Cloudflare's docs say so), so only these fields are read:
    Status (0 is NOERROR, 3 is NXDOMAIN, per IANA's DNS RCODE registry) and Answer's type and data.
    """
    wanted = {"A": 1, "AAAA": 28}[rrtype]
    version = 4 if rrtype == "A" else 6
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {"status": "failed", "reason": "The resolver's answer wasn't the JSON expected."}
    if not isinstance(data, dict) or not isinstance(data.get("Status"), int):
        return {"status": "failed", "reason": "The resolver's answer had no status."}
    if data["Status"] != 0:
        return {"status": "none", "reason": "The resolver says the name doesn't exist."}
    addresses = []
    for item in data.get("Answer") if isinstance(data.get("Answer"), list) else []:
        if (
            isinstance(item, dict)
            and item.get("type") == wanted
            and isinstance(item.get("data"), str)
        ):
            address = judging.address_of(item["data"], version)
            if address:
                addresses.append(address)
    if not addresses:
        return {"status": "none", "reason": "The resolver had no address of that kind."}
    return {"status": "ok", "addresses": sorted(set(addresses))}


def _query(name: str, size: int, ident: int) -> bytes:
    """A DNS query for an A record, padded to `size` bytes with an EDNS padding option.

    RFC 7830 defines the padding option (code 12). Padding makes the packet exactly `size` bytes,
    so a path that can't carry it drops it. Nothing else is asked for.
    """
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    question = labels + b"\x00" + struct.pack("!HH", 1, 1)
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 1)
    # The OPT record's fixed part is 11 bytes: name, type, class, TTL and data length.
    pad = max(0, size - (len(header) + len(question) + 11) - 4)
    options = struct.pack("!HH", 12, pad) + bytes(pad) if pad else b""
    opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, len(options)) + options
    return header + question + opt


def walk(local: dict, net: Net | None = None, clock: Callable[[], float] = time.time) -> dict:
    """Send the walk's requests and return what came back, as plain data for `outside.judge`.

    `local` is `here`'s data, for the routes that exist. It's read here only to choose the families
    to try. The whole walk stops at `judging.DEADLINE` seconds, with anything left out saying so.
    """
    net = net or Net()
    deadline = time.monotonic() + judging.DEADLINE
    routes = local.get("routes") if isinstance(local.get("routes"), dict) else {}
    families: dict[str, dict] = {}
    clock_read: dict = {}
    for family, _label, version in judging.FAMILIES:
        part = routes.get(f"v{version}") if isinstance(routes.get(f"v{version}"), dict) else {}
        if judging.default_route(part) is None:
            families[family] = {}
            continue
        families[family] = _family(net, version, deadline, clock)
        if not clock_read and families[family].get("http", {}).get("date"):
            clock_read = {
                "date": families[family]["http"]["date"],
                "local": families[family]["http"]["local"],
            }
    _second_host(net, families, deadline)
    # Random labels, so no cache or earlier answer can make the resolver's reply look right.
    tamper = {
        "invalid": _nonexistent(net, made_up_name("invalid"), deadline),
        "random": _nonexistent(net, made_up_name("example.com"), deadline),
    }
    # Path size is tested over IPv4 only, since its two queries go out over IPv4.
    if families.get("ipv4"):
        families["ipv4"]["path"] = _path(net, deadline)
    return {"families": families, "tamper": tamper, "clock": clock_read}


def _family(net: Net, version: int, deadline: float, clock: Callable[[], float]) -> dict:
    """One family's requests: DNS, TCP, plain HTTP, HTTPS, then the DoH answer for comparison."""
    family = FAMILY[version]
    part: dict = {}
    seconds = budget(deadline)
    if seconds is None:
        return {"dns": _late(), "tcp": _late(), "http": _late(), "https": _late(), "doh": _late()}
    status, reason, found = net.resolve(judging.WALK_HOST, family, seconds)
    part["dns"] = {
        "status": status,
        "reason": reason,
        "addresses": [address for address, _sock in found],
    }
    if status == "ok":
        part["tcp"], part["https"] = _tcp_and_tls(
            net, found[0][1], family, judging.WALK_HOST, deadline
        )
    else:
        part["tcp"] = {"status": "skipped", "reason": "No address to connect to."}
        part["https"] = {"status": "skipped", "reason": "No address to connect to.", "hosts": []}
    seconds = budget(deadline)
    part["http"] = (
        net.http(family, judging.CAPTIVE_URL, seconds, clock) if seconds is not None else _late()
    )
    seconds = budget(deadline)
    doh_type = "A" if version == 4 else "AAAA"
    part["doh"] = (
        net.doh(family, judging.WALK_HOST, doh_type, seconds) if seconds is not None else _late()
    )
    return part


def _tcp_and_tls(net: Net, sockaddr: tuple, family: int, host: str, deadline: float):
    """The TCP step, then the HTTPS step on the same connection. Both are reported.

    HTTPS is "ok" only when the chain verifies against the system's trust store. A chain that
    doesn't verify is reported as "verify", and a connection that fails as "failed".
    """
    seconds = budget(deadline)
    if seconds is None:
        return _late(), _https_skipped()
    try:
        sock = net.connect(sockaddr, family, seconds)
    except OSError as exc:
        return {"status": "failed", "reason": _reason(exc)}, _https_skipped("No TCP connection.")
    seconds = budget(deadline)
    if seconds is None:
        sock.close()
        return {"status": "ok"}, _https_skipped()
    result = net.tls(sock, host, seconds)
    return {"status": "ok"}, {
        "status": result["status"],
        "reason": result.get("reason", ""),
        "hosts": [{"host": host, **result}],
    }


def _https_skipped(reason: str = "Out of time.") -> dict:
    return {"status": "skipped", "reason": reason, "hosts": []}


def _second_host(net: Net, families: dict, deadline: float) -> None:
    """The second fixed host's certificate, on the first family whose walk-host HTTPS worked."""
    for _family_name, _label, version in judging.FAMILIES:
        part = families.get(_family_name) or {}
        https = part.get("https") or {}
        if not (https.get("hosts") and https["hosts"][0].get("status") == "ok"):
            continue
        seconds = budget(deadline)
        if seconds is None:
            return
        status, _text, found = net.resolve(judging.TLS_HOSTS[1], FAMILY[version], seconds)
        seconds = budget(deadline)
        if status == "ok" and found and seconds is not None:
            _tcp, extra = _tcp_and_tls(
                net, found[0][1], FAMILY[version], judging.TLS_HOSTS[1], deadline
            )
            https["hosts"] = [*https["hosts"], *extra.get("hosts", [])]
        return


def _nonexistent(net: Net, name: str, deadline: float) -> dict:
    seconds = budget(deadline)
    if seconds is None:
        return {"status": "skipped", "reason": "Out of time.", "addresses": []}
    status, reason, found = net.resolve(name, socket.AF_UNSPEC, seconds)
    return {"status": status, "reason": reason, "addresses": [address for address, _s in found]}


def _path(net: Net, deadline: float) -> dict:
    """Two queries: a small one, then one that fills a full Ethernet frame. Compared in order."""
    small_seconds = budget(deadline)
    if small_seconds is None:
        return {"status": "failed", "reason": "Out of time."}
    small = net.udp(judging.PATH_SMALL, min(PATH_WAIT, small_seconds))
    if small is None:
        return {"status": "failed", "reason": "Couldn't send the path size query."}
    if small is False:
        return {"status": "none"}
    large_seconds = budget(deadline)
    if large_seconds is None:
        return {"status": "failed", "reason": "Out of time."}
    large = net.udp(judging.PATH_LARGE, min(PATH_WAIT, large_seconds))
    if large is None:
        return {"status": "failed", "reason": "Couldn't send the large path size query."}
    return {"status": "ok" if large else "lost_large"}


def _late() -> dict:
    return {"status": "skipped", "reason": "Out of time: the walk stops after a fixed time."}
