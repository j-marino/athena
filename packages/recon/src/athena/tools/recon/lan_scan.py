"""Network discovery's sending: the only code in recon that probes other devices.

It runs only from `athena recon network scan`, after a person said yes that time, and only on a
range in the scope they set (`lan_store.py`). Never from `athena recon` with no option, never from
the page by itself, and never in the background.

Why Python sockets and not nmap: Athena's sandbox has no variant with network access, and adding
one would weaken the rule that recipes have none. nmap outside the sandbox would be a second
program parsing hostile answers with nothing around it. Python's sockets need no root (Fedora's
`ping_group_range` lets every user send unprivileged ICMP echo), every packet goes through one
rate limiter, and every answer is read by `lan_wire.py`'s capped readers. The findings still offer
nmap commands to copy.

The guards:

- Every packet waits for `Pacer`, which allows at most `rate` a second and stops the whole scan at
  its time limit or on Ctrl+C. Nothing is sent outside it.
- Unicast packets only go to addresses in the range. Multicast goes to mDNS's, SSDP's and
  WS-Discovery's link-local groups only, from this machine's own address on that network.
- Web requests (UPnP descriptions, page titles and a router's port maps) only go to addresses in
  the range. Every request and every redirect is checked before it's sent, by an httpx hook as
  well, like `tools/web/scope.py`. Bodies are capped, and no cookies or environment proxies are
  used. A port map is read with two actions only (`lan_wire.PORT_MAP_ACTIONS`), never changed.
- No connection is ever sent data, apart from those web requests: a port check connects and
  closes. No password is ever tried.
- A deep scan (`--deep`, agreed to separately) also asks smart devices what they are. Those
  questions are one list in `iot_wire.py`, they only read, and a device gets one only if it already
  hinted it's that kind. On SSH, telnet and FTP it reads what the server says first, and says
  nothing back.
"""

import ipaddress
import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import wait as wait_for
from http.cookiejar import CookieJar, DefaultCookiePolicy

import httpx

from athena.core.distro import install_hint
from athena.domains.recon import iot, network
from athena.tools.recon import iot_wire, lan_wire

MAX_ANSWERS = 2000
MAX_BODY = 64 * 1024
WORKERS = 32
CONNECT_SECONDS = 1.0
HTTP_TIMEOUT = httpx.Timeout(3.0, connect=2.0)
MAX_REDIRECTS = 3
MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
# WS-Discovery: the same IPv4 group as SSDP, on its own port (OASIS WS-Discovery: 3702).
WSD = ("239.255.255.250", 3702)
MAX_GATEWAYS = 2  # UPnP internet gateways whose port maps are read. Most homes have one.


class Stopped(Exception):
    """The scan reached its time limit, or a person pressed Ctrl+C."""


class Refused(Exception):
    """A request to somewhere outside the scope. Nothing was sent."""


class Pacer:
    """One limit for everything a scan sends: at most `rate` a second, and a deadline.

    Thread-safe, since port checks run in a small pool. `wait(kind)` blocks until the next slot,
    counts the packet under `kind`, and raises Stopped once the deadline passes or `stop` is set.
    """

    def __init__(
        self,
        rate: float,
        seconds: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        stop: threading.Event | None = None,
    ):
        self.interval = 1.0 / max(1.0, min(float(rate), network.MAX_RATE))
        self.clock, self.sleep = clock, sleep
        self.stop = stop or threading.Event()
        self.started = clock()
        self.deadline = self.started + seconds
        self.next = self.started
        self.sent: dict[str, int] = {}
        self.times: list[float] = []
        self.reason = ""
        self._lock = threading.Lock()

    def check(self) -> None:
        if self.stop.is_set():
            self.reason = self.reason or "interrupted"
            raise Stopped(self.reason)
        if self.clock() >= self.deadline:
            self.reason = self.reason or "time_limit"
            self.stop.set()
            raise Stopped(self.reason)

    def wait(self, kind: str) -> None:
        with self._lock:
            self.check()
            slot = max(self.clock(), self.next)
            self.next = slot + self.interval
        delay = slot - self.clock()
        if delay > 0:
            self.sleep(delay)
        with self._lock:
            self.check()
            self.sent[kind] = self.sent.get(kind, 0) + 1
            self.times.append(slot)

    def until(self, seconds: float) -> float:
        """When a wait for answers should end: `seconds` from now, but never past the deadline."""
        return min(self.clock() + seconds, self.deadline)

    def elapsed(self) -> float:
        return round(self.clock() - self.started, 1)


class Net:
    """The sockets. Tests pass a fake `make_socket`, so nothing real is ever sent from them."""

    def __init__(self, make_socket: Callable = socket.socket, transport=None):
        self.make_socket = make_socket
        self.transport = transport

    # -- Who's there

    def ping(self, targets: list[str], pacer: Pacer, version: int, wait: float) -> set[str]:
        """Unprivileged ICMP echo to each target, then answers until `wait` runs out."""
        family = socket.AF_INET if version == 4 else socket.AF_INET6
        proto = socket.IPPROTO_ICMP if version == 4 else socket.IPPROTO_ICMPV6
        sock = self.make_socket(family, socket.SOCK_DGRAM, proto)
        answered: set[str] = set()
        try:
            sock.settimeout(0.0)
            for number, target in enumerate(targets):
                pacer.wait("ping")
                try:
                    sock.sendto(lan_wire.echo_request(number, version), (target, 0))
                except OSError:
                    pass  # No route, or the neighbour didn't answer: that address is just absent.
                self._drain(sock, answered, version)
            self._listen(
                sock, pacer, wait, lambda data, source: self._echo(data, source, answered, version)
            )
        finally:
            sock.close()
        return answered

    @staticmethod
    def _echo(data: bytes, source: str, answered: set, version: int) -> None:
        if lan_wire.is_echo_reply(data, version):
            answered.add(source)

    def _drain(self, sock, answered: set, version: int) -> None:
        for _ in range(64):
            try:
                data, source = sock.recvfrom(lan_wire.MAX_PACKET)
            except (BlockingIOError, TimeoutError, InterruptedError):
                return
            except OSError:
                return
            self._echo(data, source[0], answered, version)

    def _listen(self, sock, pacer: Pacer, wait: float, handle: Callable) -> None:
        """Answers on one or more sockets, taking turns, until `wait` runs out."""
        socks = sock if isinstance(sock, list) else [sock]
        end = pacer.until(wait)
        answers = 0
        while pacer.clock() < end and answers < MAX_ANSWERS and not pacer.stop.is_set():
            for each in list(socks):
                each.settimeout(max(0.01, min(0.25 / len(socks), end - pacer.clock())))
                try:
                    data, source = each.recvfrom(lan_wire.MAX_PACKET)
                except (TimeoutError, BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    socks.remove(each)
                    if not socks:
                        return
                    continue
                answers += 1
                handle(data[: lan_wire.MAX_PACKET], source[0])

    def connect(
        self, targets: list[tuple[str, int]], pacer: Pacer, kind: str = "tcp"
    ) -> dict[tuple[str, int], str]:
        """A TCP connect to each (address, port), closed at once: "open", "closed" or "none"."""
        results: dict[tuple[str, int], str] = {}

        def one(target: tuple[str, int]) -> None:
            pacer.wait(kind)
            family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
            sock = self.make_socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
            try:
                sock.settimeout(CONNECT_SECONDS)
                sock.connect(target)
                results[target] = "open"
            except ConnectionRefusedError:
                results[target] = "closed"
            except OSError:
                results[target] = "none"
            finally:
                sock.close()

        pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="athena-lan")
        futures = [pool.submit(one, target) for target in targets]
        try:
            pending = set(futures)
            while pending:
                _done, pending = wait_for(pending, timeout=0.2)
        except KeyboardInterrupt:
            pacer.stop.set()
            pacer.reason = "interrupted"
            raise
        finally:
            # Workers still waiting for a slot see the stop and end; none starts anything new.
            pool.shutdown(wait=True, cancel_futures=True)
        for future in futures:
            error = future.exception()
            if error is not None and not isinstance(error, Stopped):
                raise error
        if pacer.stop.is_set():
            raise Stopped(pacer.reason)
        return results

    def first_words(self, targets: list[tuple[str, int]], pacer: Pacer) -> dict:
        """What each server says by itself on connecting. Nothing is sent to it."""
        said: dict[tuple[str, int], bytes] = {}
        for target in targets:
            pacer.wait("tcp")
            family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
            sock = self.make_socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
            try:
                sock.settimeout(CONNECT_SECONDS)
                sock.connect(target)
                said[target] = sock.recv(512)
            except OSError:
                pass
            finally:
                sock.close()
        return said

    # -- Asking devices to describe themselves

    def multicast(
        self,
        group: tuple[str, int],
        packets: list[bytes],
        local: str,
        pacer: Pacer,
        kind: str,
        wait: float,
    ) -> list[tuple[str, bytes]]:
        """Send to a link-local multicast group from our own address, then collect answers."""
        if group not in (MDNS, SSDP, WSD):
            raise Refused(f"{group[0]} isn't one of the groups Athena asks.")
        sock = self.make_socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        answers: list[tuple[str, bytes]] = []
        listener = None
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
            # mDNS asks for 255, which receivers may check. SSDP stays on this link.
            ttl = 255 if group == MDNS else 1
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
            sock.bind((local, 0))
            # Phones answer mDNS to the group rather than to the asker, so for mDNS a second
            # socket listens there too. It's bound to the group's own address, so it only ever
            # sees mDNS sent to everyone, never the packets meant for this machine's responder.
            listener = self._group_listener(local) if group == MDNS else None
            for packet in packets:
                pacer.wait(kind)
                sock.sendto(packet, group)
            socks = [sock, listener] if listener else [sock]
            self._listen(socks, pacer, wait, lambda data, source: answers.append((source, data)))
        finally:
            sock.close()
            if listener:
                listener.close()
        return answers

    def _group_listener(self, local: str):
        sock = self.make_socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(MDNS)
            membership = socket.inet_aton(MDNS[0]) + socket.inet_aton(local)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        except OSError:
            sock.close()
            return None
        return sock

    def unicast(
        self,
        targets: list[str],
        port: int,
        packet: bytes,
        local: str,
        pacer: Pacer,
        kind: str,
        wait: float,
    ) -> list[tuple[str, bytes]]:
        """One UDP packet to each target's port, from one socket, then collect answers."""
        sock = self.make_socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        answers: list[tuple[str, bytes]] = []
        try:
            sock.bind((local, 0))
            for target in targets:
                pacer.wait(kind)
                try:
                    sock.sendto(packet, (target, port))
                except OSError:
                    pass
            self._listen(sock, pacer, wait, lambda data, source: answers.append((source, data)))
        finally:
            sock.close()
        return answers

    # -- Web pages and UPnP descriptions, inside the scope only

    def client(self, scope: str) -> httpx.Client:
        net = ipaddress.ip_network(scope)

        def guard(request: httpx.Request) -> None:
            check_url(request.url, net)
            request.headers.pop("cookie", None)

        return httpx.Client(
            transport=self.transport or httpx.HTTPTransport(retries=0, verify=False),
            timeout=HTTP_TIMEOUT,
            follow_redirects=False,
            trust_env=False,
            # Devices use self-made certificates, and Athena only reads a title: nothing secret
            # is sent, so an unverified HTTPS page is no worse than plain HTTP.
            verify=False,
            cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])),
            headers={"User-Agent": "athena", "Accept": "*/*"},
            event_hooks={"request": [guard]},
        )

    def fetch(self, http: httpx.Client, url: str, scope: str, pacer: Pacer) -> dict:
        """GET one page in the scope, following up to 3 redirects, each checked first."""
        net = ipaddress.ip_network(scope)
        current = httpx.URL(url)
        for _ in range(MAX_REDIRECTS + 1):
            check_url(current, net)
            pacer.wait("http")
            try:
                with http.stream("GET", current) as response:
                    body = b""
                    for chunk in response.iter_bytes():
                        body += chunk
                        if len(body) >= MAX_BODY:
                            break
                    status = response.status_code
                    location = response.headers.get("location")
                    server = response.headers.get("server", "")
            except httpx.HTTPError:
                return {"status": None}
            if 300 <= status < 400 and location:
                try:
                    current = current.join(location)
                except (httpx.InvalidURL, ValueError):
                    return {"status": status, "server": server}
                continue
            return {"status": status, "server": server, "body": body[:MAX_BODY]}
        return {"status": None}

    def soap(
        self, http: httpx.Client, url: str, scope: str, pacer: Pacer, headers: dict, body: bytes
    ) -> dict:
        """POST one read-only UPnP action to a control address in the scope. No redirects.

        The body comes from `lan_wire.soap_request`, which only builds the two read actions.
        """
        check_url(url, ipaddress.ip_network(scope))
        pacer.wait("soap")
        try:
            with http.stream("POST", url, content=body, headers=headers) as response:
                raw = b""
                for chunk in response.iter_bytes():
                    raw += chunk
                    if len(raw) > lan_wire.MAX_XML:
                        break
                status = response.status_code
        except httpx.HTTPError:
            return {"status": None, "error": "no_answer"}
        if len(raw) > lan_wire.MAX_XML:
            return {"status": status, "error": "too_big"}
        if 300 <= status < 400:
            return {"status": status, "error": "redirect"}
        return {"status": status, "body": raw}


def check_url(url: httpx.URL | str, net) -> None:
    """Only http or https, to an address literal inside the scope. Raises Refused otherwise."""
    try:
        url = httpx.URL(str(url))
        host = ipaddress.ip_address(url.host)
    except (httpx.InvalidURL, TypeError, ValueError) as exc:
        raise Refused("it is outside your scope: not an address") from exc
    if url.scheme not in ("http", "https") or url.userinfo or host not in net:
        raise Refused(f"{lan_wire.clean(str(url.host), 60)} is outside your scope")


# ---- The scan


def scan(
    item: dict,
    local: dict,
    rate: int = network.RATE,
    limit: int = network.LIMIT,
    net: Net | None = None,
    neighbours: Callable[[str], dict] = network.neighbours,
    makers: Callable[[set], dict] = network.makers,
    pacer: Pacer | None = None,
    progress: Callable[[str], None] = lambda message: None,
    deep: bool = False,
) -> dict:
    """Discover devices in one scope entry. Returns plain data for `network.judge`.

    Stops cleanly at the time limit or on Ctrl+C, and returns what it found so far, marked so.
    """
    net = net or Net()
    pacer = pacer or Pacer(rate, limit)
    scope = item["range"]
    network_ = ipaddress.ip_network(scope)
    face = next((f for f in local.get("interfaces", []) if f["name"] == item.get("interface")), {})
    own = [a for a in face.get("addresses", []) if ipaddress.ip_address(a) in network_]
    if not own:
        raise Refused(
            f"This machine has no address in {scope} right now, so it isn't on that network. "
            "Nothing was sent."
        )
    gateway = local.get("gateways", {}).get(item.get("interface", ""), "")
    data: dict = {
        "range": scope,
        "interface": item.get("interface", ""),
        "self": own,
        "gateway": gateway if gateway and ipaddress.ip_address(gateway) in network_ else "",
        "rate": rate,
        "limit": limit,
        "deep": deep,
        "today": time.strftime("%Y-%m-%d"),
        "hosts": {},
        "steps": {},
        "refused": [],
        "stopped": "",
    }
    try:
        _run(data, net, pacer, network_, own, neighbours, progress)
        if deep:
            progress("Asking smart devices what they are...")
            _identify(data, net, pacer, own[0], makers)
    except Stopped:
        data["stopped"] = pacer.reason or "time_limit"
    except KeyboardInterrupt:
        pacer.stop.set()
        data["stopped"] = "interrupted"
    name_makers(data, neighbours, makers)
    data["sent"] = dict(pacer.sent)
    data["seconds"] = pacer.elapsed()
    return data


def _host(data: dict, address: str) -> dict:
    return data["hosts"].setdefault(address, {"ports": []})


def _run(data, net: Net, pacer: Pacer, network_, own, neighbours, progress) -> None:
    steps = data["steps"]
    version = network_.version
    local = own[0]

    progress("Pinging every address...")
    sweep = network.targets(data["range"], own)
    if version == 6:
        sweep = ["ff02::1%" + data["interface"]]
    try:
        for address in net.ping(sweep, pacer, version, wait=2.0):
            address = address.split("%")[0]
            if _inside(address, network_):
                _host(data, address)["ping"] = True
        steps["ping"] = {"status": "ran"}
    except OSError:
        steps["ping"] = {
            "status": "skipped",
            "reason": "This system doesn't let normal users ping (net.ipv4.ping_group_range), so "
            "Athena relied on the neighbour table and port checks.",
        }

    table = neighbours(data["range"])
    steps["neighbours"] = (
        {"status": "ran"}
        if table
        else {
            "status": "failed",
            "reason": "The neighbour table (ip -j neigh) was empty or couldn't be read.",
        }
    )
    for address, entry in table.items():
        if network.present(entry) and address not in own:
            _host(data, address)["mac"] = entry["mac"]

    # Neighbours that failed to answer the pings' address lookups aren't there. Anything else
    # might be a device that ignores pings and dropped out of the table, so try two web ports.
    absent = {a for a, e in table.items() if e.get("state") in ("FAILED", "INCOMPLETE")}
    unknown = [a for a in sweep if a not in data["hosts"] and a not in absent and "%" not in a]
    if unknown:
        progress("Trying web ports on addresses that didn't answer...")
        found = net.connect([(a, p) for a in unknown for p in network.DISCOVERY_PORTS], pacer)
        for (address, port), state in found.items():
            if state in ("open", "closed"):
                host = _host(data, address)
                if state == "open":
                    host["ports"] = sorted({*host["ports"], port})
    steps["tcp"] = {"status": "ran"}

    if version == 4:
        progress("Asking devices for their names (mDNS)...")
        _mdns(data, net, pacer, local, network_)
        progress("Looking for UPnP devices (SSDP)...")
        locations = _ssdp(data, net, pacer, local, network_)
        progress("Asking Windows PCs, printers and cameras (WS-Discovery)...")
        _wsd(data, net, pacer, local, network_)
    else:
        for step in ("mdns", "ssdp", "upnp", "wsd"):
            steps[step] = {"status": "skipped", "reason": "Only asked on IPv4 ranges."}
        locations = {}

    found_hosts = sorted(data["hosts"], key=ipaddress.ip_address)
    ports = (*network.PORTS, *iot.DEEP_PORTS) if data["deep"] else network.PORTS
    progress(f"Checking {len(ports)} ports on {len(found_hosts)} devices...")
    targets = [(a, p) for a in found_hosts for p in ports]
    for (address, port), state in net.connect(targets, pacer).items():
        if state == "open":
            host = _host(data, address)
            host["ports"] = sorted({*host["ports"], port})
    steps["ports"] = {"status": "ran"}

    if version == 4 and found_hosts:
        progress("Asking for Windows network names (NetBIOS)...")
        packet = lan_wire.netbios_status_request()
        for source, answer in net.unicast(found_hosts, 137, packet, local, pacer, "netbios", 1.5):
            name = lan_wire.netbios_name(answer)
            if name and source in data["hosts"]:
                data["hosts"][source]["netbios"] = name
        steps["netbios"] = {"status": "ran"}
    else:
        steps["netbios"] = {"status": "skipped", "reason": "Only asked on IPv4 ranges."}

    progress("Reading web page titles and UPnP descriptions...")
    _web(data, net, pacer, locations)


def _inside(address: str, network_) -> bool:
    try:
        return ipaddress.ip_address(address) in network_
    except ValueError:
        return False


def _mdns(data, net: Net, pacer: Pacer, local: str, network_) -> None:
    answers = net.multicast(MDNS, lan_wire.mdns_queries(), local, pacer, "mdns", 2.5)
    # Then ask about the service types devices listed that aren't among the common ones.
    listed: list[str] = []
    for source, packet in answers:
        if _inside(source, network_) and source not in data["self"]:
            for kind in lan_wire.mdns_info(lan_wire.dns_records(packet))["types"]:
                if kind not in lan_wire.MDNS_TYPES and kind not in listed:
                    listed.append(kind)
    if listed:
        query = lan_wire.dns_query([(f"{kind}.local", 12) for kind in listed[:20]])
        answers += net.multicast(MDNS, [query], local, pacer, "mdns", 2.0)
    merged: dict[str, dict] = {}
    for source, packet in answers:
        if not _inside(source, network_) or source in data["self"]:
            continue
        info = lan_wire.mdns_info(lan_wire.dns_records(packet))
        merge_mdns(merged.setdefault(source, empty_mdns()), info)
    for source, info in merged.items():
        _host(data, source)["mdns"] = info
    data["steps"]["mdns"] = {"status": "ran"}


def empty_mdns() -> dict:
    return {"names": [], "hosts": [], "services": [], "txt": {}, "iot": {}}


def merge_mdns(into: dict, info: dict) -> None:
    """One more mDNS answer from the same device. The first name for anything wins."""
    offered = [{"type": t, "instance": "", "port": None} for t in info["types"]]
    for field, cap in (("names", 6), ("hosts", 4)):
        for name in info[field]:
            if name not in into[field] and len(into[field]) < cap:
                into[field].append(name)
    for service in [*info["services"], *offered]:
        if service["type"] not in {s["type"] for s in into["services"]}:
            into["services"].append(service)
    into["services"] = into["services"][:30]
    for key, value in info["txt"].items():
        into["txt"].setdefault(key, value)
    for kind, values in info["iot"].items():
        into["iot"].setdefault(kind, {}).update(values)


def _ssdp(data, net: Net, pacer: Pacer, local: str, network_) -> dict[str, list[str]]:
    packets = [lan_wire.msearch(), lan_wire.msearch()]
    answers = net.multicast(SSDP, packets, local, pacer, "ssdp", 3.0)
    locations: dict[str, list[str]] = {}
    for source, packet in answers:
        if not _inside(source, network_) or source in data["self"]:
            continue
        headers = lan_wire.ssdp_headers(packet)
        if not headers:
            continue
        host = _host(data, source)
        upnp = host.setdefault("upnp", {})
        if headers.get("server"):
            upnp.setdefault("server", headers["server"])
        if "InternetGatewayDevice" in headers.get("st", ""):
            upnp["igd"] = True
        # A TV can be several UPnP devices at once (a screen, a DIAL app launcher), each with
        # its own description. Up to three per device are read.
        found = locations.setdefault(source, [])
        if headers.get("location") and headers["location"] not in found and len(found) < 3:
            found.append(headers["location"])
    data["steps"]["ssdp"] = {"status": "ran"}
    return locations


def _web(data, net: Net, pacer: Pacer, locations: dict[str, list[str]]) -> None:
    scope = data["range"]
    network_ = ipaddress.ip_network(scope)
    with net.client(scope) as http:
        described = 0
        pairs = [(source, url) for source, urls in locations.items() for url in urls]
        for source, location in pairs:
            try:
                answer = net.fetch(http, location, scope, pacer)
            except Refused as exc:
                data["refused"].append(f"{lan_wire.clean(location, 100)} ({exc})")
                continue
            body = answer.get("body")
            if answer.get("status") == 200 and body:
                info = lan_wire.device_xml(body)
                if "error" not in info:
                    upnp = _host(data, source).setdefault("upnp", {})
                    controls = info.pop("wan_control", [])
                    _merge_upnp(upnp, info)
                    _keep_controls(data, upnp, controls, location, source, scope)
                    described += 1
        if "upnp" not in data["steps"]:
            data["steps"]["upnp"] = (
                {"status": "ran"}
                if not locations or described
                else {
                    "status": "failed",
                    "reason": "UPnP devices answered, but none of their descriptions "
                    "could be read.",
                }
            )
        _port_maps(data, net, pacer, scope, http)
        for address in sorted(data["hosts"], key=ipaddress.ip_address):
            host = data["hosts"][address]
            for port in host["ports"]:
                scheme = network.WEB_PORTS.get(port)
                if not scheme:
                    continue
                name = f"[{address}]" if network_.version == 6 else address
                try:
                    answer = net.fetch(http, f"{scheme}://{name}:{port}/", scope, pacer)
                except Refused as exc:
                    data["refused"].append(f"{name}:{port} ({exc})")
                    continue
                host.setdefault("web", {})[str(port)] = {
                    "scheme": scheme,
                    "status": answer.get("status"),
                    "server": lan_wire.clean(answer.get("server", ""), 60),
                    "title": lan_wire.html_title(answer.get("body") or b""),
                }
    data["steps"]["web"] = {"status": "ran"}


def _identify(data, net: Net, pacer: Pacer, local: str, makers) -> None:
    """A deep scan's last step: each device's model and firmware, if its own hints say who to ask.

    The questions are read-only and come from `iot_wire`. Nothing is switched or logged in to.
    """
    hosts, steps = data["hosts"], data["steps"]
    steps["identify"] = {"status": "failed", "reason": "It stopped before this was finished."}
    macs = {h["mac"] for h in hosts.values() if h.get("mac")}
    named = makers(macs) if macs else {}
    for host in hosts.values():
        host["maker"] = named.get(host.get("mac"), "")
    order = sorted(hosts, key=ipaddress.ip_address)
    talkers = [(a, p) for a in order for p in iot_wire.BANNER_PORTS if p in hosts[a]["ports"]]
    for (address, port), words in net.first_words(talkers, pacer).items():
        if line := iot_wire.banner(words):
            hosts[address].setdefault("banners", {})[str(port)] = line
    scope = data["range"]
    version = ipaddress.ip_network(scope).version
    with net.client(scope) as http:
        for address in order:
            name = f"[{address}]" if version == 6 else address
            for port, path, read in iot_wire.questions(hosts[address]):
                try:
                    answer = net.fetch(http, f"http://{name}:{port}{path}", scope, pacer)
                except Refused as exc:
                    data["refused"].append(f"{name}:{port} ({exc})")
                    continue
                if answer.get("status") == 200 and (said := read(answer.get("body") or b"")):
                    hosts[address]["identity"] = said
                    break
    if version == 4:
        for wants, port, packet, read in (
            (iot_wire.wants_kasa, iot_wire.KASA_PORT, iot_wire.kasa_question(), iot_wire.kasa),
            (iot_wire.wants_wiz, iot_wire.WIZ_PORT, iot_wire.WIZ_QUESTION, iot_wire.wiz),
        ):
            asked = [a for a in order if wants(hosts[a]) and "identity" not in hosts[a]]
            if not asked:
                continue
            for source, answer in net.unicast(asked, port, packet, local, pacer, "ask", 1.5):
                if source in asked and (said := read(answer)):
                    hosts[source]["identity"] = said
    steps["identify"] = {"status": "ran"}


def _merge_upnp(upnp: dict, info: dict) -> None:
    """One more description for a device: the first name and model win, lists add up."""
    for key, value in info.items():
        if key in ("services", "device_types"):
            upnp[key] = list(dict.fromkeys([*upnp.get(key, []), *value]))[:30]
        elif key == "igd":
            upnp["igd"] = bool(upnp.get("igd") or value)
        elif value:
            upnp.setdefault(key, value)


def _keep_controls(
    data: dict, upnp: dict, controls: list[dict], location: str, source: str, scope: str
) -> None:
    """Keep a description's port-forwarding addresses only if they're in the scope and are the
    address that answered. Any other is refused, and never requested."""
    kept = upnp.setdefault("wan_control", [])
    for item in controls:
        try:
            url = httpx.URL(location).join(item["control"])
            check_url(url, ipaddress.ip_network(scope))
        except (Refused, httpx.InvalidURL, ValueError) as exc:
            reason = exc if isinstance(exc, Refused) else "it isn't a usable address"
            data["refused"].append(f"{lan_wire.clean(item['control'], 100)} ({reason})")
            continue
        if str(url.host) != source:
            data["refused"].append(
                f"{lan_wire.clean(item['control'], 100)} (it isn't on the address that answered)"
            )
            continue
        if len(kept) < 2:
            kept.append({"service": item["service"], "control": str(url)})


def _port_maps(data: dict, net: Net, pacer: Pacer, scope: str, http: httpx.Client) -> None:
    """Read each UPnP internet gateway's outside address kind and port maps. Read only.

    Only the two actions in `lan_wire.PORT_MAP_ACTIONS` are ever sent. The outside address is
    reduced to its kind before anything is kept, so the address itself is never stored.
    """
    gateways = [
        (address, host)
        for address, host in sorted(
            data["hosts"].items(), key=lambda pair: ipaddress.ip_address(pair[0])
        )
        if isinstance(host.get("upnp"), dict) and host["upnp"].get("igd") is True
    ][:MAX_GATEWAYS]
    if not gateways:
        data["steps"]["upnp_maps"] = {
            "status": "skipped",
            "reason": "No UPnP internet gateway in this range answered.",
        }
        return
    problems = []
    for _address, host in gateways:
        controls = host["upnp"].get("wan_control") or []
        if not controls:
            problems.append("an internet gateway's description named no port-forwarding service")
            continue
        control = controls[0]
        try:
            outside = _outside(net, http, scope, pacer, control)
            mappings, unreadable, truncated, problem = _read_maps(net, http, scope, pacer, control)
        except Refused as exc:
            problems.append(f"a port-map address was refused ({exc})")
            continue
        host["port_maps"] = {
            "outside": outside,
            "mappings": mappings,
            "unreadable": unreadable,
            "truncated": truncated,
            "problem": problem,
        }
        if problem:
            problems.append(problem)
        if truncated:
            problems.append(
                f"more than {lan_wire.MAX_MAPPINGS} port maps; only the first "
                f"{lan_wire.MAX_MAPPINGS} were read"
            )
    data["steps"]["upnp_maps"] = (
        {"status": "failed", "reason": "; ".join(problems)} if problems else {"status": "ran"}
    )


def _ask(
    net: Net, http: httpx.Client, scope: str, pacer: Pacer, control: dict, action: str, index=None
) -> dict:
    headers, body = lan_wire.soap_request(action, control["service"], index)
    answer = net.soap(http, control["control"], scope, pacer, headers, body)
    if "body" not in answer:
        return {"error": answer.get("error") or "no_answer", "status": answer.get("status")}
    reply = lan_wire.soap_reply(answer["body"])
    reply["status"] = answer.get("status")
    return reply


def _outside(net: Net, http: httpx.Client, scope: str, pacer: Pacer, control: dict) -> str:
    reply = _ask(net, http, scope, pacer, control, "GetExternalIPAddress")
    value = reply.get("values", {}).get("NewExternalIPAddress", "")
    return network.outside_kind(value) if value else "unknown"


def _read_maps(
    net: Net, http: httpx.Client, scope: str, pacer: Pacer, control: dict
) -> tuple[list[dict], int, bool, str]:
    """Port maps by index, until the router says there are no more, or the limit is reached."""
    mappings, unreadable = [], 0
    for index in range(lan_wire.MAX_MAPPINGS + 1):
        reply = _ask(net, http, scope, pacer, control, "GetGenericPortMappingEntry", index)
        if reply.get("error") == "fault" and reply.get("code") in lan_wire.NO_MORE_MAPS:
            return mappings, unreadable, False, ""
        if reply.get("error") or reply.get("status") != 200:
            why = reply.get("error") or f"status {reply.get('status')}"
            return mappings, unreadable, False, f"A port map couldn't be read ({why})"
        if index == lan_wire.MAX_MAPPINGS:
            return mappings, unreadable, True, ""
        mapping = lan_wire.port_mapping(reply.get("values", {}))
        if mapping["external"] and mapping["protocol"]:
            mappings.append(mapping)
        else:
            unreadable += 1
    return mappings, unreadable, False, ""  # pragma: no cover - the loop returns above


def _wsd(data, net: Net, pacer: Pacer, local: str, network_) -> None:
    """One WS-Discovery probe. Names and kinds come from devices in the scope only."""
    answers = net.multicast(WSD, [lan_wire.wsd_probe()], local, pacer, "wsd", 2.0)
    for source, packet in answers:
        if not _inside(source, network_) or source in data["self"]:
            continue
        matches = lan_wire.wsd_matches(packet)
        if not matches:
            continue
        # The addresses inside a match are never followed: only its types and scopes are kept.
        wsd = _host(data, source).setdefault("wsd", {"types": [], "names": []})
        for match in matches:
            for key in ("types", "names"):
                for value in match[key]:
                    if value not in wsd[key] and len(wsd[key]) < 20:
                        wsd[key].append(value)
    data["steps"]["wsd"] = {"status": "ran"}


def name_makers(data: dict, neighbours, makers) -> None:
    """Hardware addresses from the neighbour table, and their makers. Nothing is sent."""
    for address, entry in neighbours(data["range"]).items():
        if address in data["hosts"] and network.present(entry):
            data["hosts"][address]["mac"] = entry["mac"]
    macs = {h["mac"] for h in data["hosts"].values() if h.get("mac")}
    found = makers(macs) if macs else {}
    for host in data["hosts"].values():
        if host.get("mac"):
            host["maker"] = found.get(host["mac"], "")
    data["steps"]["makers"] = (
        {"status": "ran"}
        if not macs or any(found.values())
        else {
            "status": "failed",
            "reason": f"No maker could be named. Is hwdata installed? {install_hint('hwdata')}",
        }
    )
