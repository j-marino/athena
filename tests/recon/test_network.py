"""Network discovery: a scope only a person sets, asked every time, rate-limited, judged plainly.

Nothing here touches a real network. The scan runs against `FakeLan`, a made-up network behind
fake sockets and an `httpx.MockTransport`, on a fake clock, and an autouse fixture fails the test
if a real socket is made.
"""

import ipaddress
import json
import os
import re
import socket
import struct
import threading

import httpx
import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import grants
from athena.core import report_view as rv
from athena.core.registry import discover
from athena.domains.recon import network
from athena.safety import probe
from athena.tools.recon import cli_network, lan_scan, lan_store, lan_wire

runner = CliRunner()
REAL_SCAN = lan_scan.scan
RANGE = "192.168.1.144/28"
SELF = "192.168.1.150"
ROUTER, CAMERA, PRINTER, PLUG, PHONE = (f"192.168.1.{n}" for n in (145, 146, 147, 148, 149))
LOCAL = {
    "failure": "",
    "interfaces": [
        {
            "name": "wlan0",
            "bridge": False,
            "up": True,
            "networks": ["192.168.1.0/24", "fd12:3456:789a::/64", "fe80::/64"],
            "addresses": [SELF, "fd12:3456:789a::5", "fe80::5"],
        },
        {
            "name": "docker0",
            "bridge": True,
            "up": False,
            "networks": ["172.17.0.0/22"],
            "addresses": ["172.17.0.1"],
        },
    ],
    "gateways": {"wlan0": ROUTER},
}
HOSTILE = "[bold red]Evil\x1b[31m\x07 Printer"


@pytest.fixture(autouse=True)
def no_real_sockets(monkeypatch):
    """Any real socket fails the test, so nothing can be sent from here."""

    def refuse(*args, **kwargs):
        raise AssertionError("a real socket was made")

    monkeypatch.setattr(lan_scan.Net.__init__, "__defaults__", (refuse, None))
    monkeypatch.setattr(network, "local", lambda: LOCAL)


# ---- A made-up network


def dns_answer(records: list[tuple[str, int, bytes]]) -> bytes:
    """An mDNS answer packet: (name, type, raw rdata) records."""
    out = struct.pack("!HHHHHH", 0, 0x8400, 0, len(records), 0, 0)
    for name, kind, rdata in records:
        out += lan_wire._encode_name(name) + struct.pack("!HHIH", kind, 1, 120, len(rdata)) + rdata
    return out


def printer_mdns(name: str = HOSTILE) -> bytes:
    instance = f"{name}._ipp._tcp.local"
    txt = b"".join(bytes([len(s)]) + s for s in (b"ty=[link]OfficeJet\x1b]8;;x", b"pw=secret"))
    return dns_answer(
        [
            ("_ipp._tcp.local", 12, lan_wire._encode_name(instance)),
            (instance, 33, struct.pack("!HHH", 0, 0, 631) + lan_wire._encode_name("prn.local")),
            (instance, 16, txt),
            ("prn.local", 1, ipaddress.IPv4Address(PRINTER).packed),
        ]
    )


WAN = "urn:schemas-upnp-org:service:WANIPConnection:1"


def igd_xml(control: str = "/ctl/IPConn") -> bytes:
    return f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>[bold]Home Hub\x1b[2J</friendlyName><manufacturer>Example</manufacturer>
<modelName>Hub 6</modelName>
<serviceList><service><serviceType>{WAN}</serviceType>
<controlURL>{control}</controlURL></service></serviceList></device></root>""".encode()


IGD_XML = igd_xml()
# Port maps the fake router keeps: one on for a camera, one off, one to an address off the scope.
MAP_CAMERA = {
    "NewRemoteHost": "",
    "NewExternalPort": "8443",
    "NewProtocol": "TCP",
    "NewInternalPort": "443",
    "NewInternalClient": CAMERA,
    "NewEnabled": "1",
    "NewPortMappingDescription": "[bold]Cam\x1b web",
}
MAP_PHONE_OFF = dict(
    MAP_CAMERA, NewExternalPort="62000", NewProtocol="UDP", NewInternalPort="62078",
    NewInternalClient=PHONE, NewEnabled="0", NewPortMappingDescription="Off",
)  # fmt: skip
MAP_ELSEWHERE = dict(
    MAP_CAMERA, NewExternalPort="9000", NewInternalPort="9000",
    NewInternalClient="203.0.113.9", NewPortMappingDescription="Elsewhere",
)  # fmt: skip


def soap_response(action: str, values: dict) -> bytes:
    inside = "".join(f"<{k}>{v}</{k}>" for k, v in values.items())
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        f'<s:Body><u:{action}Response xmlns:u="{WAN}">{inside}</u:{action}Response>'
        "</s:Body></s:Envelope>"
    ).encode()


def soap_fault(code: int) -> bytes:
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        "<s:Body><s:Fault><faultcode>s:Client</faultcode><detail><UPnPError>"
        f"<errorCode>{code}</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>"
    ).encode()


def wsd_reply(types: str, scopes: str, xaddrs: str = "http://203.0.113.9/dev") -> bytes:
    """A WS-Discovery ProbeMatches, with an address that points off the scope."""
    return (
        '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><soap:Body>'
        f"<d:ProbeMatches><d:ProbeMatch><d:Types>{types}</d:Types>"
        f"<d:Scopes>{scopes}</d:Scopes><d:XAddrs>{xaddrs}</d:XAddrs></d:ProbeMatch>"
        "</d:ProbeMatches></soap:Body></soap:Envelope>"
    ).encode()


CAMERA_WSD = wsd_reply(
    "dn:NetworkVideoTransmitter",
    "onvif://www.onvif.org/name/Front%20door onvif://www.onvif.org/hardware/ABC",
)


class Clock:
    def __init__(self):
        self.now = 1000.0
        self.lock = threading.Lock()

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        with self.lock:
            self.now += max(0.0, seconds)


class FakeLan:
    """Devices that answer like real ones. Records every packet, so tests can check them."""

    def __init__(
        self,
        clock: Clock,
        ssdp_location: str = f"http://{ROUTER}:5000/desc.xml",
        control: str = "/ctl/IPConn",
    ):
        self.clock = clock
        self.control = control
        self.outside = "81.2.69.142"  # A public address: its kind is read, never printed.
        self.mappings = [MAP_CAMERA, MAP_PHONE_OFF, MAP_ELSEWHERE]
        self.maps_fault = 0  # When set, every port-map question gets this fault.
        self.wsd = [(CAMERA, CAMERA_WSD)]
        self.sent: list[tuple[float, str, object]] = []
        self.lock = threading.Lock()
        self.devices = {
            ROUTER: {"ping": True, "ports": {53, 80, 443}},
            CAMERA: {"ping": False, "ports": {23, 80, 554}},
            PRINTER: {"ping": True, "ports": {631, 9100}},
            PLUG: {"ping": True, "ports": {1883}},
            PHONE: {"ping": True, "ports": {62078}},
        }
        self.mdns = [(PRINTER, printer_mdns()), ("8.8.8.8", printer_mdns("Outside"))]
        self.ssdp = [
            (
                ROUTER,
                (
                    "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
                    f"LOCATION: {ssdp_location}\r\nSERVER: \x1b[31mLinux UPnP/1.0\r\n\r\n"
                ).encode(),
            )
        ]
        self.requests: list[httpx.Request] = []

    def socket(self, family, kind, proto=0):
        return FakeSocket(self, family, kind, proto)

    def neighbours(self, scope: str) -> dict:
        found = {
            str(a): {"mac": "", "state": "FAILED"}
            for a in ipaddress.ip_network(scope).hosts()
            if str(a) not in self.devices
        }
        macs = {
            ROUTER: "d0:1b:f4:00:00:01",
            CAMERA: "c0:56:e3:00:00:02",
            PRINTER: "3c:2a:f4:00:00:03",
            PLUG: "24:0a:c4:00:00:04",
            PHONE: "da:a1:19:00:00:05",
        }
        # A device a test removed from `devices` has left the table, as a phone that went to sleep.
        found.update(
            {a: {"mac": m, "state": "REACHABLE"} for a, m in macs.items() if a in self.devices}
        )
        return found

    @staticmethod
    def makers(macs: set) -> dict:
        names = {
            "d0": "Sagemcom Broadband SAS",
            "c0": "Hangzhou Hikvision Digital",
            "24": "Espressif Inc.",
        }
        return {mac: names.get(mac[:2], "") for mac in macs}

    def soap(self, request: httpx.Request) -> httpx.Response:
        action = request.headers["SOAPAction"].split("#")[-1].strip('"')
        if self.maps_fault:
            return httpx.Response(500, content=soap_fault(self.maps_fault))
        if action == "GetExternalIPAddress":
            reply = {"NewExternalIPAddress": self.outside}
            return httpx.Response(200, content=soap_response(action, reply))
        index = int(re.search(rb"<NewPortMappingIndex>(\d+)<", request.content)[1])
        if index >= len(self.mappings):
            return httpx.Response(500, content=soap_fault(713))
        return httpx.Response(200, content=soap_response(action, self.mappings[index]))

    def transport(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            if request.method == "POST":
                return self.soap(request)
            if request.url.path == "/desc.xml":
                return httpx.Response(200, content=igd_xml(self.control))
            if request.url.host == CAMERA:
                return httpx.Response(
                    200,
                    content=b"<html><title>[bold]Cam\x1b[31m Login</title></html>",
                    headers={"server": "Webs"},
                )
            return httpx.Response(200, content=b"<title>Hub</title>")

        return httpx.MockTransport(handle)


class FakeSocket:
    def __init__(self, lan: FakeLan, family, kind, proto):
        self.lan, self.family, self.kind, self.proto = lan, family, kind, proto
        self.queue: list[tuple[bytes, tuple]] = []
        self.timeout = None

    def settimeout(self, value):
        self.timeout = value

    def setsockopt(self, *args):
        pass

    def bind(self, address):
        assert address == lan_scan.MDNS or address[0] == SELF, "only from its own address"

    def close(self):
        pass

    def _log(self, what, where):
        with self.lan.lock:
            self.lan.sent.append((self.lan.clock(), what, where))

    def sendto(self, packet: bytes, where: tuple):
        host = where[0]
        if self.kind == socket.SOCK_DGRAM and self.proto == socket.IPPROTO_ICMP:
            self._log("ping", host)
            if self.lan.devices.get(host, {}).get("ping"):
                reply = b"\0" + packet[1:]
                self.queue.append((reply, (host, 0)))
            return len(packet)
        if where == lan_scan.MDNS:
            self._log("mdns", host)
            self.queue += [(data, (source, 5353)) for source, data in self.lan.mdns]
        elif where == lan_scan.WSD:
            self._log("wsd", host)
            self.queue += [(data, (source, 3702)) for source, data in self.lan.wsd]
        elif where == lan_scan.SSDP:
            self._log("ssdp", host)
            self.queue += [(data, (source, 1900)) for source, data in self.lan.ssdp]
        else:
            self._log("udp", where)
        return len(packet)

    def recvfrom(self, size):
        if self.queue:
            return self.queue.pop(0)
        if not self.timeout:
            raise BlockingIOError
        self.lan.clock.sleep(self.timeout)
        raise TimeoutError

    def connect(self, where):
        self._log("tcp", where)
        device = self.lan.devices.get(where[0])
        if device is None:
            raise TimeoutError
        if where[1] not in device["ports"]:
            raise ConnectionRefusedError


def run_scan(lan: FakeLan | None = None, rate: int = 50, limit: int = 120, clock=None):
    clock = clock or Clock()
    lan = lan or FakeLan(clock)
    pacer = lan_scan.Pacer(rate, limit, clock=clock, sleep=clock.sleep)
    net = lan_scan.Net(lan.socket, lan.transport())
    item = {"range": RANGE, "interface": "wlan0"}
    data = REAL_SCAN(
        item, LOCAL, rate, limit, net=net, neighbours=lan.neighbours, makers=lan.makers, pacer=pacer
    )
    return data, lan


@pytest.fixture
def scanned():
    return run_scan()


# ---- The scope


@pytest.mark.parametrize(
    ("value", "words"),
    [
        ("8.8.8.0/24", "isn't a private range"),
        ("100.64.0.0/24", "isn't a private range"),
        ("2001:db8::/64", "isn't a private range"),
        ("192.168.0.0/16", "more than Athena will scan"),
        ("10.0.0.0/21", "more than Athena will scan"),
        ("10.1.2.0/24", "isn't directly connected"),
        ("172.17.0.0/22", "isn't directly connected"),
        ("not a range", "isn't a network range"),
    ],
)
def test_the_scope_refuses_public_big_and_unconnected_ranges(value, words):
    with pytest.raises(network.ScopeRefused, match=words):
        lan_store.add(value, local=LOCAL)
    assert lan_store.entries() == []


def test_the_scope_takes_your_own_private_networks():
    assert lan_store.add("192.168.1.77/24", local=LOCAL) == {
        "range": "192.168.1.0/24",
        "interface": "wlan0",
    }
    assert lan_store.add("fd12:3456:789a::/64", local=LOCAL)["interface"] == "wlan0"
    assert lan_store.add(RANGE, local=LOCAL)["range"] == RANGE
    # A container bridge only when it's named.
    assert lan_store.add("172.17.0.0/22", "docker0", local=LOCAL)["interface"] == "docker0"
    assert lan_store.ranges() == [
        "192.168.1.0/24",
        "fd12:3456:789a::/64",
        RANGE,
        "172.17.0.0/22",
    ]
    lan_store.remove("172.17.0.0/22")
    assert "172.17.0.0/22" not in lan_store.ranges()


def test_nothing_is_ever_added_by_itself(monkeypatch):
    # An agent is told to ask, and never handed the command.
    result = runner.invoke(build_app(discover()), ["recon", "network"])
    assert "Ask the person" in result.output and "scope add" not in result.output
    monkeypatch.setattr(cli_network, "terminal", lambda: True)
    result = runner.invoke(build_app(discover()), ["recon", "network"])
    assert result.exit_code == 0
    assert "athena recon network scope add 192.168.1.0/24" in result.output
    result = runner.invoke(build_app(discover()), ["recon", "network", "scope", "list"])
    assert "empty" in result.output
    assert not lan_store.scope_file().exists() and lan_store.entries() == []
    assert network.suggestions(LOCAL["interfaces"]) == ["192.168.1.0/24"]


def test_the_cli_refuses_with_a_reason():
    result = runner.invoke(
        build_app(discover()), ["recon", "network", "scope", "add", "1.1.1.0/24"]
    )
    assert result.exit_code == 2 and "private" in result.output


# ---- Asking first


@pytest.fixture
def person(monkeypatch):
    """A person at a terminal who types the right password. Holds what they were asked."""
    asked = []
    monkeypatch.setattr(cli_network, "terminal", lambda: True)
    monkeypatch.setattr(probe, "person_refused", lambda question: asked.append(question) or "")
    return asked


@pytest.fixture
def scans(monkeypatch):
    calls = []

    def fake(item, local, rate, limit, progress=None, deep=False):
        calls.append({**item, "deep": True} if deep else item)
        data, _lan = run_scan()
        return data

    monkeypatch.setattr(lan_scan, "scan", fake)
    lan_store.add(RANGE, local=LOCAL)
    return calls


@pytest.mark.parametrize("words", [["scan"], ["scan", "--yes"], ["scope", "add", "192.168.1.0/24"]])
@pytest.mark.parametrize("terminal", [False, True])
def test_nothing_happens_without_the_password(scans, monkeypatch, words, terminal):
    """Not with --yes, not by typing yes, and not from a terminal an agent opened."""
    monkeypatch.setattr(cli_network, "terminal", lambda: terminal)
    monkeypatch.setattr(probe, "person_refused", lambda question: probe.NOT_AGREED)
    app = build_app(discover())
    result = runner.invoke(app, ["recon", "network", *words], input="y\ny\n")
    said = " ".join(result.output.split())
    assert result.exit_code != 0
    assert ("nobody agreed" if terminal else "ask them to do it") in said
    assert scans == [] and lan_store.ranges() == [RANGE]
    assert not lan_store.memory_file().exists()
    for arguments in (["recon"], ["recon", "--json"], ["recon", "network", "devices"]):
        runner.invoke(app, arguments)
    assert scans == []


def test_adding_a_range_asks_for_the_password_naming_it(person):
    app = build_app(discover())
    result = runner.invoke(app, ["recon", "network", "scope", "add", "192.168.1.0/24"])
    assert result.exit_code == 0 and lan_store.ranges() == ["192.168.1.0/24"]
    assert person == ["sudo password to add 192.168.1.0/24: "]


def test_a_range_outside_the_scope_is_never_scanned(scans, person):
    result = runner.invoke(build_app(discover()), ["recon", "network", "scan", "192.168.1.0/24"])
    assert result.exit_code == 2 and "isn't in your scope" in result.output
    assert scans == [] and person == []


def test_agreeing_scans_and_remembers(scans, person):
    result = runner.invoke(build_app(discover()), ["recon", "network", "scan"])
    assert result.exit_code == 0, result.output
    assert len(scans) == 1 and person == [f"sudo password to scan {RANGE} now: "]
    said = " ".join(result.output.split())
    assert "probes a second" in said and "If you're somewhere else, say no" in said
    assert "Cameras or video recorders" in result.output and "What to look at" in result.output
    again = runner.invoke(build_app(discover()), ["recon", "network", "scan", "--json"])
    assert len(person) == 2  # It's asked every time.
    report = json.loads(again.stdout)
    assert report["command"]["name"] == "network scan"
    rules = {f["rule"] for f in report["findings"]}
    assert {"recon.network.camera_open", "recon.network.mqtt", "recon.network.upnp_igd"} <= rules
    assert "recon.network.new_device" not in rules  # Same devices as last time.


def test_an_agent_scans_only_while_a_person_allows_it(scans, monkeypatch):
    monkeypatch.setattr(cli_network, "terminal", lambda: False)
    monkeypatch.setattr(probe, "person_refused", lambda question: pytest.fail("asked"))
    app = build_app(discover())
    grants.give("scan", "192.168.99.0/24", 3, 60)  # Another range doesn't count.
    assert runner.invoke(app, ["recon", "network", "scan"]).exit_code == 2 and scans == []
    grants.give("scan", RANGE, 1, 60)
    assert runner.invoke(app, ["recon", "network", "scan", "--json"]).exit_code == 0
    assert len(scans) == 1
    refused = runner.invoke(app, ["recon", "network", "scan"])
    assert refused.exit_code == 2 and f"athena agent allow scan {RANGE}" in " ".join(
        refused.output.split()
    )
    assert len(scans) == 1


# ---- The rate limit


def test_the_pacer_never_goes_faster_than_its_rate():
    clock = Clock()
    pacer = lan_scan.Pacer(50, 120, clock=clock, sleep=clock.sleep)
    for _ in range(200):
        pacer.wait("ping")
    gaps = [b - a for a, b in zip(pacer.times, pacer.times[1:], strict=False)]
    assert min(gaps) >= 0.02 - 1e-9
    assert pacer.sent == {"ping": 200} and clock.now - 1000.0 >= 199 * 0.02 - 1e-9


def test_the_pacer_stops_at_its_time_limit_and_on_request():
    clock = Clock()
    pacer = lan_scan.Pacer(10, 5, clock=clock, sleep=clock.sleep)
    with pytest.raises(lan_scan.Stopped):
        for _ in range(1000):
            pacer.wait("tcp")
    assert pacer.reason == "time_limit" and pacer.sent["tcp"] <= 51
    stopped = lan_scan.Pacer(10, 5, clock=clock, sleep=clock.sleep)
    stopped.stop.set()
    with pytest.raises(lan_scan.Stopped):
        stopped.wait("ping")
    assert stopped.sent == {}


def test_a_whole_scan_keeps_to_the_rate(scanned):
    data, lan = scanned
    times = sorted(t for t, _what, _where in lan.sent)
    for index, start in enumerate(times):
        in_one_second = [t for t in times[index:] if t < start + 1.0 - 1e-9]
        assert len(in_one_second) <= 50
    assert data["sent"]["ping"] == 13  # Every address in the /28 but this machine's.
    assert sum(data["sent"].values()) == len(lan.sent) + len(lan.requests)


def test_a_scan_that_runs_out_of_time_says_so():
    data, _lan = run_scan(rate=1, limit=10)
    assert data["stopped"] == "time_limit"
    findings, checks = network.judge(data)
    timing = next(c for c in checks if c.id == "recon.network.time")
    assert timing.status == "failed" and "limit" in timing.reason


def test_ctrl_c_stops_cleanly(monkeypatch):
    clock = Clock()
    lan = FakeLan(clock)
    calls = {"n": 0}

    def interrupted(seconds):
        calls["n"] += 1
        if calls["n"] == 5:
            raise KeyboardInterrupt
        clock.sleep(seconds)

    pacer = lan_scan.Pacer(50, 120, clock=clock, sleep=interrupted)
    net = lan_scan.Net(lan.socket, lan.transport())
    data = lan_scan.scan(
        {"range": RANGE, "interface": "wlan0"},
        LOCAL,
        net=net,
        neighbours=lan.neighbours,
        makers=lan.makers,
        pacer=pacer,
    )
    assert data["stopped"] == "interrupted"
    sent = len(lan.sent)
    assert sent < 13 and pacer.stop.is_set()


# ---- Only inside the scope


def test_everything_unicast_goes_inside_the_range(scanned):
    data, lan = scanned
    scope = ipaddress.ip_network(RANGE)
    for _time, what, where in lan.sent:
        host = where[0] if isinstance(where, tuple) else where
        if what in ("mdns", "ssdp", "wsd"):
            assert host in ("224.0.0.251", "239.255.255.250")
        else:
            assert ipaddress.ip_address(host) in scope, (what, where)
    for request in lan.requests:
        assert ipaddress.ip_address(request.url.host) in scope
    assert "8.8.8.8" not in data["hosts"]


@pytest.mark.parametrize(
    "location",
    ["http://203.0.113.9:5000/desc.xml", "http://user@192.168.1.145/x", "file:///etc/passwd"],
)
def test_an_ssdp_location_outside_the_scope_is_refused(location):
    clock = Clock()
    data, lan = run_scan(FakeLan(clock, location), clock=clock)
    assert not any(r.url.path == "/desc.xml" for r in lan.requests)
    assert data["refused"] and "outside your scope" in data["refused"][0]
    assert "igd" in json.dumps(data["hosts"][ROUTER])  # From the SSDP answer's ST, still.


def test_a_redirect_out_of_the_scope_is_refused():
    clock = Clock()
    lan = FakeLan(clock)
    seen = []

    def handle(request):
        seen.append(request)
        return httpx.Response(302, headers={"location": "http://203.0.113.9/steal"})

    net = lan_scan.Net(lan.socket, httpx.MockTransport(handle))
    pacer = lan_scan.Pacer(50, 120, clock=clock, sleep=clock.sleep)
    with net.client(RANGE) as http:
        with pytest.raises(lan_scan.Refused):
            net.fetch(http, f"http://{ROUTER}/", RANGE, pacer)
        # The hook refuses a request even when it's built by hand.
        with pytest.raises(lan_scan.Refused):
            http.get("http://203.0.113.9/")
    assert [str(r.url.host) for r in seen] == [ROUTER]


# ---- Untrusted text


def test_hostile_mdns_text_stays_plain():
    info = lan_wire.mdns_info(lan_wire.dns_records(printer_mdns()))
    assert info["services"][0]["type"] == "_ipp._tcp"
    assert info["services"][0]["port"] == 631
    assert all("\x1b" not in n and "\x07" not in n for n in info["names"])
    assert "[bold red]Evil Printer" in info["names"]
    assert "pw" not in info["txt"] and "\x1b" not in info["txt"]["ty"]


def test_hostile_ssdp_and_web_text_render_as_plain_text(scanned):
    data, _lan = scanned
    findings, checks = network.judge(data)
    text = rv.to_text(rv.renderables(cli_network.view(data, findings, checks), details=True))
    assert "[bold red]Evil Printer" in text and "[bold]Home Hub" in text
    assert "[bold]Cam Login" in text
    assert "\x1b" not in text and "\x07" not in text


@pytest.mark.parametrize(
    "packet",
    [
        b"",
        b"\0" * 11,
        struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c",  # A pointer to itself.
        struct.pack("!HHHHHH", 0, 0x8400, 0, 65535, 0, 0) + b"\x01a\x00",
        struct.pack("!HHHHHH", 0, 0x0000, 0, 1, 0, 0) + b"\x00" * 10,  # A query, not an answer.
    ],
)
def test_bad_dns_packets_give_nothing(packet):
    assert lan_wire.dns_records(packet) == []


def test_upnp_xml_refuses_entities_and_reads_the_device():
    bomb = (
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><root><device>&a;</device></root>'
    )
    assert lan_wire.device_xml(bomb) == {"error": "refused"}
    assert lan_wire.device_xml("<root/>".encode("utf-16"))["error"] == "refused"
    assert lan_wire.device_xml(b"x" * (lan_wire.MAX_XML + 1)) == {"error": "too_big"}
    found = lan_wire.device_xml(IGD_XML)
    assert found["igd"] is True and found["model"] == "Hub 6"
    assert found["friendly_name"].startswith("[bold]Home Hub")
    assert "\x1b" not in found["friendly_name"]


def test_netbios_and_titles_are_read_safely():
    name = b"DESKTOP-1\x1b[31m".ljust(15, b" ")
    answer = (
        b"\0" * 12 + b"\x20" + b"A" * 32 + b"\0" + b"\0" * 10 + b"\x01" + name + b"\x00\x04\x00"
    )
    assert lan_wire.netbios_name(answer) == "DESKTOP-131m"
    assert lan_wire.netbios_name(b"short") == ""
    assert lan_wire.html_title(b"<title>A &amp; B\x1b[2J</title>") == "A & B"


# ---- Judging


def kinds(data):
    return {d["address"]: (d["kind"], d["confidence"]) for d in network.devices(data)}


def test_made_up_service_names_come_last():
    raw = {
        "mdns": {
            "names": [
                "nearby-presence-nsd-bcfba46e-aabc-44ee-977c-b52f9ac5314d",
                "_!@#$%_runestone",
            ],
            "hosts": ["android_x", "Android_X"],
        }
    }
    assert network._device(PHONE, raw, False)["names"] == [
        "android_x",
        "nearby-presence-nsd-bcfba46e-aabc-44ee-977c-b52f9ac5314d",
        "_!@#$%_runestone",
    ]


def test_devices_are_classified(scanned):
    data, _lan = scanned
    assert kinds(data) == {
        ROUTER: ("router", "likely"),
        CAMERA: ("camera", "likely"),
        PRINTER: ("printer", "likely"),
        PLUG: ("smart_home", "likely"),
        PHONE: ("phone", "likely"),
    }
    assert SELF not in kinds(data)


@pytest.mark.parametrize(
    ("device", "kind", "confidence"),
    [
        ({"services": ["_googlecast._tcp"]}, "tv", "likely"),
        ({"services": ["_spotify-connect._tcp", "_raop._tcp"]}, "speaker", "likely"),
        ({"maker": "Synology Incorporated", "ports": [445, 5000]}, "nas", "likely"),
        ({"maker": "Nintendo Co.,Ltd"}, "console", "likely"),
        ({"maker": "Espressif Inc."}, "smart_home", "possible"),
        ({"models": ["iPhone14,2"]}, "phone", "likely"),
        ({"upnp_types": ["urn:schemas-upnp-org:device:MediaRenderer:1"]}, "tv", "possible"),
        ({"ports": [554]}, "camera", "possible"),
        ({"ports": [22]}, "computer", "possible"),
        ({}, "unknown", "possible"),
        ({"gateway": True}, "router", "likely"),
    ],
)
def test_classification_rules(device, kind, confidence):
    found = network.classify(device)
    assert (found["kind"], found["confidence"]) == (kind, confidence)


def test_findings_say_saw_means_do(scanned):
    data, _lan = scanned
    findings, _checks = network.judge(data)
    by_rule = {}
    for finding in findings:
        by_rule.setdefault(finding.rule, []).append(finding)
    assert by_rule["recon.network.camera_open"][0].severity == "high"  # Telnet on a camera.
    assert "telnet" in by_rule["recon.network.camera_open"][0].title
    assert CAMERA in by_rule["recon.network.plain_web"][0].detail
    assert by_rule["recon.network.upnp_igd"][0].subject == "d0:1b:f4:00:00:01"
    assert "1883" in by_rule["recon.network.mqtt"][0].detail
    assert "printer" in by_rule["recon.network.devices"][0].detail
    for finding in findings:
        assert "Saw:" in finding.detail and "Means:" in finding.detail and "Do:" in finding.detail
    commands = [a.argv for f in findings for a in f.actions]
    for argv in commands:
        assert not any(HOSTILE[:5] in part or "\x1b" in part for part in argv)
    assert all(
        a.needs_network for f in findings for a in f.actions if a.argv[0] in ("nmap", "curl")
    )


def test_an_unknown_maker_and_a_private_address_are_explained(scanned):
    data, _lan = scanned
    rules = {f.rule: f for f in network.judge(data)[0]}
    assert PRINTER in rules["recon.network.unknown_maker"].detail
    assert PHONE in rules["recon.network.private_address"].detail


def test_a_new_device_is_noticed():
    data, _lan = run_scan()
    memory = network.empty_memory()
    found = network.devices(data)
    network.remember(memory, RANGE, [d for d in found if d["address"] != PLUG], "2026-12-01")
    data["known"] = memory["ranges"][RANGE]["devices"]
    data["previous_scans"] = 1
    new = [f for f in network.judge(data)[0] if f.rule == "recon.network.new_device"]
    assert len(new) == 1 and PLUG in new[0].detail
    assert network.graph(data)["nodes"][-2]["new"] is True  # The plug, in address order.


def test_the_graph_has_this_machine_the_router_and_each_device(scanned):
    data, _lan = scanned
    graph = network.graph(data)
    assert graph["schema"] == network.GRAPH_SCHEMA and graph["range"] == RANGE
    ids = {node["id"]: node for node in graph["nodes"]}
    assert ids["self"]["role"] == "this machine" and ids["self"]["address"] == SELF
    assert ids[f"device:{ROUTER}"]["role"] == "router"
    assert ids[f"device:{PRINTER}"]["services"] == ["_ipp._tcp"]
    assert {"from": "self", "to": f"device:{ROUTER}", "kind": "gateway"} in graph["edges"]
    assert len(graph["edges"]) == len(graph["nodes"]) - 1
    json.dumps(graph)


# ---- Remembering


def test_the_memory_file_is_private_and_holds_no_network_name(scans, monkeypatch, person):
    result = runner.invoke(build_app(discover()), ["recon", "network", "scan"])
    assert result.exit_code == 0, result.output
    file = lan_store.memory_file()
    assert oct(file.stat().st_mode & 0o777) == "0o600"
    assert oct(file.parent.stat().st_mode & 0o777) == "0o700"
    saved = json.loads(file.read_text())
    assert list(saved["ranges"]) == [RANGE]
    device = saved["ranges"][RANGE]["devices"]["d0:1b:f4:00:00:01"]
    keys = {"maker", "names", "kind", "label", "first_seen", "last_seen", "scans", "ports"}
    assert set(device) == keys
    raw = file.read_text().casefold()
    for word in ("ssid", "bssid", "wifi", "wlan0", ROUTER, CAMERA, "location", "192.168.1.1"):
        assert word.casefold() not in raw.replace(RANGE.casefold(), ""), word


def test_naming_and_forgetting(scans, person):
    app = build_app(discover())
    runner.invoke(app, ["recon", "network", "scan"])
    result = runner.invoke(app, ["recon", "network", "name", "D0-1B-F4-00-00-01", "Hub [x]"])
    assert result.exit_code == 0, result.output
    listed = runner.invoke(app, ["recon", "network", "devices"]).output
    assert "Hub [x]" in listed
    again = runner.invoke(app, ["recon", "network", "scan"])
    assert "Hub [x]" in again.output
    assert runner.invoke(app, ["recon", "network", "name", "aa:aa:aa:aa:aa:aa", "x"]).exit_code == 2
    assert runner.invoke(app, ["recon", "network", "forget", "d0:1b:f4:00:00:01"]).exit_code == 0
    assert "d0:1b:f4:00:00:01" not in lan_store.load_memory()["ranges"][RANGE]["devices"]
    assert runner.invoke(app, ["recon", "network", "forget", RANGE]).exit_code == 0
    assert lan_store.load_memory()["ranges"] == {}
    runner.invoke(app, ["recon", "network", "scan"])
    assert runner.invoke(app, ["recon", "network", "forget", "--all"]).exit_code == 0
    assert not lan_store.memory_file().exists()


def test_removing_a_range_forgets_its_devices(scans, person):
    runner.invoke(build_app(discover()), ["recon", "network", "scan"])
    assert lan_store.load_memory()["ranges"]
    lan_store.remove(RANGE)
    raw = json.loads(lan_store.memory_file().read_text())
    assert raw["ranges"] == {}


def test_a_stopped_scan_is_not_remembered(monkeypatch, person):
    lan_store.add(RANGE, local=LOCAL)

    def stopped(item, local, rate, limit, progress=None, deep=False):
        return run_scan(rate=1, limit=10)[0]

    monkeypatch.setattr(lan_scan, "scan", stopped)
    result = runner.invoke(build_app(discover()), ["recon", "network", "scan"])
    assert "none of it was remembered" in " ".join(result.output.split())
    assert not lan_store.memory_file().exists()


def test_a_hand_edited_memory_file_is_checked(scans):
    lan_store.add(RANGE, local=LOCAL)
    file = lan_store.memory_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(
        json.dumps(
            {
                "schema": network.MEMORY_SCHEMA,
                "ranges": {
                    RANGE: {
                        "scans": 1,
                        "devices": {
                            "not-a-mac": {},
                            "aa:bb:cc:dd:ee:ff": {"label": "\x1b[2Jx", "kind": "evil"},
                        },
                    },
                    "10.9.9.0/24": {"scans": 3, "devices": {}},
                },
            }
        )
    )
    memory = lan_store.load_memory()
    assert list(memory["ranges"]) == [RANGE]
    assert memory["ranges"][RANGE]["devices"] == {
        "aa:bb:cc:dd:ee:ff": {
            "maker": "",
            "names": [],
            "kind": "unknown",
            "label": "x",
            "first_seen": "",
            "last_seen": "",
            "scans": 0,
        }
    }
    os.chmod(file, 0o644)
    lan_store.save_memory(memory)
    assert oct(file.stat().st_mode & 0o777) == "0o600"


# ---- UPnP port maps: read only, inside the scope


def _findings(data, rule):
    return [f for f in network.judge(data)[0] if f.rule == rule]


def test_each_open_door_says_where_it_leads_and_how_to_close_it(scanned):
    data, lan = scanned
    doors = _findings(data, "recon.network.port_open")
    assert len(doors) == 2  # The map that's switched off isn't open.
    camera = next(f for f in doors if "8443" in f.title)
    assert camera.severity == "medium"  # The router's outside address is public.
    assert "Front door" in camera.title and "TCP" in camera.title
    assert "Cam web" in camera.detail and "\x1b" not in camera.detail
    assert "delete the rule" in camera.detail and "Do:" in camera.detail
    elsewhere = next(f for f in doors if "9000" in f.title)
    assert "outside your scope" in elsewhere.title or "outside your scope" in elsewhere.detail
    assert "203.0.113.9" not in json.dumps([f.title + f.detail for f in doors])
    assert data["steps"]["upnp_maps"] == {"status": "ran"}
    # The outside address is read as a kind only: never printed, never kept.
    everything = json.dumps([f.title + f.detail for f in network.judge(data)[0]])
    assert "81.2.69.142" not in everything
    assert "81.2.69.142" not in json.dumps(data["hosts"][ROUTER].get("port_maps"))
    assert data["hosts"][ROUTER]["port_maps"]["outside"] == "public"


def test_a_port_tailscale_opened_itself_is_not_something_to_fix():
    router = {"mac": "", "address": "192.0.2.1", "names": [], "label": ""}
    item = {"external": 41642, "internal": 41641, "protocol": "UDP", "client": "192.0.2.9"}
    item |= {"enabled": True, "description": "NAT-PMP 41642 udp"}
    router["port_maps"] = {"outside": "public", "mappings": [item, {**item, "internal": 5000}]}
    data = {"range": "192.0.2.0/24", "self": ["192.0.2.9"]}
    tailscale, other = network._doors(data, [router])
    assert tailscale.severity == "info" and "Tailscale" in tailscale.detail
    assert "delete" not in tailscale.detail
    assert other.severity == "medium" and "delete the rule" in other.detail


def test_the_scan_sends_only_the_two_read_actions(scanned):
    _data, lan = scanned
    posts = [r for r in lan.requests if r.method == "POST"]
    assert posts  # The port maps were asked.
    assert {r.headers["SOAPAction"] for r in posts} == {
        f'"{WAN}#GetExternalIPAddress"',
        f'"{WAN}#GetGenericPortMappingEntry"',
    }
    for request in posts:
        assert b"AddPortMapping" not in request.content
        assert b"DeletePortMapping" not in request.content


def test_only_two_read_actions_can_be_built():
    assert lan_wire.PORT_MAP_ACTIONS == ("GetExternalIPAddress", "GetGenericPortMappingEntry")
    for action in (
        "AddPortMapping",
        "DeletePortMapping",
        "SetConnectionType",
        "GetExternalIPAddress;x",
    ):
        with pytest.raises(ValueError):
            lan_wire.soap_request(action, WAN)
    with pytest.raises(ValueError):
        lan_wire.soap_request("GetExternalIPAddress", "urn:schemas-upnp-org:service:Other:1")
    for index in (None, True, -1, 1000):
        with pytest.raises(ValueError):
            lan_wire.soap_request("GetGenericPortMappingEntry", WAN, index)
    headers, body = lan_wire.soap_request("GetGenericPortMappingEntry", WAN, 19)
    assert headers["SOAPAction"] == f'"{WAN}#GetGenericPortMappingEntry"'
    assert b"<NewPortMappingIndex>19</NewPortMappingIndex>" in body


@pytest.mark.parametrize(
    "control",
    [
        f"http://{PHONE}:5000/ctl",  # Another device in the range, not the one that answered.
        "http://8.8.8.8/ctl",  # Outside the range.
        f"http://user@{ROUTER}/ctl",  # With a login in the address.
        "file:///etc/passwd",
    ],
)
def test_a_control_address_elsewhere_is_refused_and_never_asked(control):
    clock = Clock()
    data, lan = run_scan(FakeLan(clock, control=control), clock=clock)
    assert not [r for r in lan.requests if r.method == "POST"]
    assert data["refused"]
    assert data["steps"]["upnp_maps"]["status"] == "failed"


@pytest.mark.parametrize(
    ("handler", "error"),
    [
        (
            lambda request: httpx.Response(302, headers={"location": "http://203.0.113.9/"}),
            "redirect",
        ),
        (lambda request: httpx.Response(200, content=b"x" * (lan_wire.MAX_XML + 5)), "too_big"),
        (
            lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("slow", request=request)),
            "no_answer",
        ),
    ],
)
def test_a_hostile_port_map_answer_is_not_followed_or_kept(handler, error):
    clock = Clock()
    lan = FakeLan(clock)
    seen = []

    def record(request):
        seen.append(request)
        return handler(request)

    net = lan_scan.Net(lan.socket, httpx.MockTransport(record))
    pacer = lan_scan.Pacer(50, 120, clock=clock, sleep=clock.sleep)
    headers, body = lan_wire.soap_request("GetExternalIPAddress", WAN)
    with net.client(RANGE) as http:
        answer = net.soap(http, f"http://{ROUTER}:5000/ctl", RANGE, pacer, headers, body)
        with pytest.raises(lan_scan.Refused):  # Off the scope: refused before any request.
            net.soap(http, "http://203.0.113.9/ctl", RANGE, pacer, headers, body)
    assert answer.get("error") == error and "body" not in answer
    assert [str(r.url.host) for r in seen] == [ROUTER]


@pytest.mark.parametrize(
    ("body", "error"),
    [
        (b"<s:Envelope><s:Body>", "unreadable"),
        (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>', "refused"),
        (b"x" * (lan_wire.MAX_XML + 1), "too_big"),
    ],
)
def test_a_hostile_port_map_reply_gives_an_error_not_values(body, error):
    assert lan_wire.soap_reply(body) == {"error": error}


def test_a_fault_and_a_map_are_read_plainly():
    assert lan_wire.soap_reply(soap_fault(713)) == {"error": "fault", "code": 713}
    reply = lan_wire.soap_reply(soap_response("GetGenericPortMappingEntry", MAP_CAMERA))
    mapping = lan_wire.port_mapping(reply["values"])
    assert mapping["external"] == 8443 and mapping["protocol"] == "TCP"
    assert mapping["client"] == CAMERA and mapping["enabled"] is True
    junk = lan_wire.port_mapping(
        {"NewExternalPort": "99999", "NewProtocol": "SCTP", "NewInternalClient": "8.8.8.8/x",
         "NewPortMappingDescription": "\x1b[2Jx"}
    )  # fmt: skip
    assert junk["external"] == 0 and junk["protocol"] == "" and junk["client"] == ""
    assert junk["description"] == "x"


def test_a_router_that_refuses_the_question_is_reported_not_passed():
    clock = Clock()
    lan = FakeLan(clock)
    lan.maps_fault = 501  # Every question gets an error, not an answer.
    data, _lan = run_scan(lan, clock=clock)
    step = data["steps"]["upnp_maps"]
    assert step["status"] == "failed" and "couldn't be read" in step["reason"]


def test_more_port_maps_than_the_limit_are_said_so():
    clock = Clock()
    lan = FakeLan(clock)
    lan.mappings = [dict(MAP_CAMERA, NewExternalPort=str(1000 + n)) for n in range(25)]
    data, _lan = run_scan(lan, clock=clock)
    step = data["steps"]["upnp_maps"]
    assert step["status"] == "failed" and "more than 20" in step["reason"]
    assert len(data["hosts"][ROUTER]["port_maps"]["mappings"]) == lan_wire.MAX_MAPPINGS


@pytest.mark.parametrize(
    ("address", "kind"),
    [
        ("81.2.69.142", "public"),
        ("192.168.0.9", "private"),
        ("100.64.3.3", "carrier"),
        ("0.0.0.0", "none"),
        ("", "unknown"),
        ("not an address", "unknown"),
    ],
)
def test_an_outside_address_is_only_ever_a_kind(address, kind):
    assert network.outside_kind(address) == kind


# ---- WS-Discovery: one more source of names and kinds


BOMB = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>'


def test_ws_discovery_names_a_camera_and_is_asked_once(scanned):
    data, lan = scanned
    camera = next(d for d in network.devices(data) if d["address"] == CAMERA)
    assert "Front door" in camera["names"]  # From the ONVIF name in its scope, percent-decoded.
    assert camera["kind"] == "camera" and camera["confidence"] == "likely"
    assert data["steps"]["wsd"] == {"status": "ran"}
    assert [what for _t, what, _w in lan.sent].count("wsd") == 1
    assert not any(r.url.host == "203.0.113.9" for r in lan.requests)  # Its address isn't followed.


def test_ws_discovery_alone_is_never_likely():
    alone = network.classify({"wsd_types": ["dn:NetworkVideoTransmitter"]})
    assert (alone["kind"], alone["confidence"]) == ("camera", "possible")
    agreed = network.classify({"wsd_types": ["wprt:PrintDeviceType"], "ports": [9100]})
    assert (agreed["kind"], agreed["confidence"]) == ("printer", "likely")


@pytest.mark.parametrize(
    "reply",
    [
        b"<soap:Envelope><soap:Body>",  # Malformed.
        BOMB,  # An entity that would expand.
        wsd_reply("dn:NetworkVideoTransmitter", "x" * 9000),  # Too big: cut short at the cap.
    ],
)
def test_hostile_ws_discovery_replies_give_nothing(reply):
    assert lan_wire.wsd_matches(reply) == []


@pytest.mark.parametrize(
    ("source", "reply"),
    [("8.8.8.8", CAMERA_WSD), (CAMERA, b"<soap:Envelope"), (CAMERA, BOMB)],
)
def test_a_hostile_ws_discovery_reply_in_a_scan_changes_nothing(source, reply):
    clock = Clock()
    lan = FakeLan(clock)
    lan.wsd = [(source, reply)]
    data, lan = run_scan(lan, clock=clock)
    assert "8.8.8.8" not in data["hosts"]
    assert "Front door" not in json.dumps(data["hosts"].get(CAMERA, {}))
    assert not any(r.url.host == "203.0.113.9" for r in lan.requests)


def test_the_multicast_groups_are_only_the_ones_asked():
    with pytest.raises(lan_scan.Refused):
        lan_scan.Net().multicast(
            ("239.255.255.250", 1901), [b"x"], SELF, lan_scan.Pacer(50, 5), "x", 1.0
        )
    assert lan_scan.WSD == ("239.255.255.250", 3702)


def test_the_question_names_ws_discovery_and_the_port_maps():
    text = network.what_is_sent(RANGE)
    assert "WS-Discovery" in text and "3702" in text
    assert "port-forwarding" in text and "nothing is added or removed" in text


# ---- What changed since the last scan


M1, M2, M3, M4, M5 = (f"aa:bb:cc:00:00:0{n}" for n in range(1, 6))


def test_compare_says_what_changed_and_never_makes_up_a_change():
    known = {
        M1: {"kind": "phone", "ports": [80]},
        M2: {"kind": "printer", "ports": [631]},
        M3: {"kind": "unknown"},  # No ports saved for it: nothing to compare with.
        M4: {"kind": "computer", "ports": [22]},
    }
    found = [
        {"mac": M1, "kind": "phone", "ports": [80, 443]},
        {"mac": M2, "kind": "computer", "ports": [631]},
        {"mac": M3, "kind": "camera", "ports": [554]},
        {"mac": M5, "kind": "tv", "ports": []},
    ]
    changes = network.compare(known, found)
    assert changes["new"] == [M5]
    assert changes["not_seen"] == [M4]  # Not seen this time, which isn't gone.
    assert changes["ports"] == {M1: {"opened": [443], "closed": []}}
    assert changes["kinds"] == {M2: {"from": "printer", "to": "computer"}}


def test_an_older_memory_file_is_read_as_it_was():
    lan_store.add(RANGE, local=LOCAL)
    file = lan_store.memory_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    old = {
        "schema": network.MEMORY_SCHEMA,
        "ranges": {
            RANGE: {
                "scans": 2,
                "last_scan": "2026-12-01T10:00:00",
                "devices": {
                    "d0:1b:f4:00:00:01": {
                        "maker": "Sagemcom",
                        "names": ["Router"],
                        "kind": "router",
                        "label": "",
                        "first_seen": "2026-11-01",
                        "last_seen": "2026-12-01",
                        "scans": 2,
                    }
                },  # fmt: skip
            }
        },
    }
    file.write_text(json.dumps(old))
    memory = lan_store.load_memory()
    assert "ports" not in memory["ranges"][RANGE]["devices"]["d0:1b:f4:00:00:01"]
    assert "changes" not in memory["ranges"][RANGE]
    said = runner.invoke(build_app(discover()), ["recon", "network", "changes"]).output
    assert "no changes saved yet" in said


def test_the_second_scan_saves_changes_and_changes_reads_them(person):
    lan_store.add(RANGE, local=LOCAL)
    clock = Clock()
    lan = FakeLan(clock)
    first, _ = run_scan(lan, clock=clock)
    lan_store.judge_and_remember(first, RANGE)
    entry = lan_store.load_memory()["ranges"][RANGE]
    assert "changes" not in entry  # A first scan has nothing to compare with.
    assert entry["devices"][PLUG_MAC]["ports"] == [1883]

    # The printer closes 631 and opens 80. The plug's phone-like sleep: it's not seen this time.
    lan.devices[PRINTER]["ports"] = {9100, 80}
    del lan.devices[PLUG]
    second, _ = run_scan(lan, clock=clock)
    findings, _checks = lan_store.judge_and_remember(second, RANGE)
    saved = lan_store.load_memory()["ranges"][RANGE]["changes"]
    assert saved["not_seen"] == [PLUG_MAC]
    assert saved["ports"][PRINTER_MAC] == {"opened": [80], "closed": [631]}
    assert "recon.network.changed" in {f.rule for f in findings}

    result = runner.invoke(build_app(discover()), ["recon", "network", "changes"])
    said = " ".join(result.output.split())
    assert "Not seen this time" in said and PLUG_MAC in said
    assert "Ports now open on" in said and "Ports not open this time on" in said
    assert "gone" not in result.output.lower()
    as_json = runner.invoke(build_app(discover()), ["recon", "network", "changes", "--json"])
    assert as_json.exit_code == 0 and ROUTER not in as_json.output
    assert "81.2.69.142" not in as_json.output

    # Naming a device keeps the saved changes.
    runner.invoke(build_app(discover()), ["recon", "network", "name", PRINTER_MAC, "Office"])
    assert lan_store.load_memory()["ranges"][RANGE]["changes"]["not_seen"] == [PLUG_MAC]


PLUG_MAC = "24:0a:c4:00:00:04"
PRINTER_MAC = "3c:2a:f4:00:00:03"


def test_an_onvif_name_is_decoded_as_utf8_and_cleaned():
    reply = wsd_reply("dn:NetworkVideoTransmitter", "onvif://www.onvif.org/name/Caf%C3%A9%1B%5B2J")
    (match,) = lan_wire.wsd_matches(reply)
    assert match["names"] == ["Café"]  # The whole escape sequence is removed, not shown.
