"""Does a real scan, a deep scan and listening tell smart devices apart? A house full of fakes.

It makes two closed network namespaces as a normal user, so nothing in them can reach a real
network. One holds the fakes, each with its own hardware address, IP address and real sockets that
speak its real formats. The other holds this machine, running the same code as
`athena recon network scan` and `listen`. Linux only, and it needs user namespaces.

    uv run python scripts/iot_lab.py                 run every check, in about a minute
    uv run python scripts/iot_lab.py --show          also print what a person would see
    uv run python scripts/iot_lab.py --pcap FILE     also record the deep scan's traffic
    uv run python scripts/iot_lab.py --map FILE      also draw the deep scan as a web page

Names, serials and addresses here are made up. 192.0.2.0/24 is set aside for examples.
"""

import argparse
import json
import os
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from athena.tools.recon import iot_wire, lan_wire

NET, SCANNER = "192.0.2.0/24", "192.0.2.200"
MDNS, SSDP, WSD = ("224.0.0.251", 5353), ("239.255.255.250", 1900), ("239.255.255.250", 3702)
MODES = ("plain", "deep", "listen")
GATEWAY_XML = b"""<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>Lab router</friendlyName><manufacturer>Example</manufacturer>
<modelName>Hub</modelName></device></root>"""


def page(title: str) -> bytes:
    return f"<html><title>{title}</title></html>".encode()


def said(**values) -> bytes:
    return json.dumps(values).encode()


def mdns(kind: str, name: str, port: int, *txt: str) -> tuple:
    return (kind, name, port, txt)


KASA = iot_wire._kasa_hide(
    json.dumps(
        {
            "system": {
                "get_sysinfo": {
                    "alias": "Kettle plug",
                    "model": "HS110(UK)",
                    "sw_ver": "1.2.6 Build 200727",
                    "latitude_i": 514000,
                    "longitude_i": -1000,
                }
            }
        }
    ).encode()
)
WIZ = said(
    method="getSystemConfig",
    result={"moduleName": "ESP01_SHRGB1C_31", "fwVersion": "1.25.0", "homeId": 99},
)
COAP = (
    b"\x50\x1e\x00\x01"  # Version 1, non-confirmable, code 0.30.
    + b"\xb3cit"  # Uri-Path (11): "cit".
    + b"\x01s"
    + b"\xed"  # Delta 3332 - 11 as 14 and two bytes, length 13 and one more.
    + struct.pack("!H", 3332 - 11 - 269)
    + bytes([len(b"SHSW-25#AB12CD#2") - 13])
    + b"SHSW-25#AB12CD#2"
    + b"\xff{}"
)
# Each fake: last byte of its address, hardware address, and what it speaks.
# `expect` is the kind Athena should give it: (plain scan, deep scan, listening). None: not checked.
# "" means it shouldn't be heard at all.
DEVICES = {
    "router": {
        "ip": 1, "mac": "e0:28:6d:00:00:01", "web": {80: {"/": page("Lab router")}},
        "greets": {23: b"\xff\xfb\x01\xff\xfb\x03\r\nLab router login: "},
        "ssdp": "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "expect": ("router", "router", None),
    },
    "shelly plug": {
        "ip": 11, "mac": "a8:03:2a:00:00:11",
        "web": {80: {"/": page("Shelly"), "/shelly": said(
            name="Heater", id="shellyplus1pm-0000", gen=2, app="Plus1PM", ver="1.4.4",
            auth_en=False)}},
        "mdns": [mdns("_shelly._tcp", "shellyplus1pm-0000", 80, "gen=2", "app=Plus1PM"),
                 mdns("_http._tcp", "shellyplus1pm-0000", 80)],
        "expect": ("smart_home", "smart_home", "smart_home"), "model": "Shelly Plus1PM",
        "firmware": "1.4.4",
    },
    "old shelly": {
        "ip": 12, "mac": "84:f3:eb:00:00:12", "says": [(iot_wire.COIOT, COAP)],
        "web": {80: {"/": page("Shelly"), "/shelly": said(
            type="SHSW-25", fw="20230913-112234/v1.14.0", auth=True)}},
        "expect": (None, "smart_home", "smart_home"), "model": "Shelly SHSW-25",
    },
    "light bridge": {
        "ip": 13, "mac": "00:17:88:00:00:13",
        "web": {80: {"/": page("hue personal wireless lighting"), "/api/config": said(
            name="Lab lights", modelid="BSB002", swversion="1965053040")}},
        "mdns": [mdns("_hue._tcp", "Hue Bridge - 000013", 443),
                 mdns("_hap._tcp", "Hue Bridge - 000013", 8080, "ci=2", "sf=0", "md=BSB002")],
        "expect": ("smart_home", "smart_home", "smart_home"), "model": "Hue bridge BSB002",
    },
    "new lock": {
        "ip": 14, "mac": "dc:a6:32:00:00:14",
        "mdns": [mdns("_hap._tcp", "Front door", 5001, "ci=6", "sf=1", "md=Lock")],
        "expect": ("smart_home", "smart_home", "smart_home"), "waiting": "HomeKit",
    },
    "new bulb": {
        "ip": 15, "mac": "24:0a:c4:00:00:15",
        "mdns": [mdns("_matterc._udp", "0123456789ABCDEF", 5540, "D=840", "CM=1", "DT=257")],
        "expect": ("smart_home", "smart_home", "smart_home"), "waiting": "Matter",
    },
    "kasa plug": {
        "ip": 16, "mac": "50:c7:bf:00:00:16", "udp": {9999: KASA}, "open": [9999],
        "expect": (None, "smart_home", ""), "model": "Kasa HS110(UK)",
        "firmware": "1.2.6 Build 200727",
    },
    "wiz bulb": {
        "ip": 17, "mac": "d8:a0:11:00:00:17", "udp": {38899: WIZ},
        "expect": (None, "smart_home", ""), "model": "WiZ ESP01_SHRGB1C_31",
    },
    "tuya socket": {
        "ip": 18, "mac": "10:d5:61:00:00:18",
        "says": [(("255.255.255.255", 6667), b"\x00\x00\x55\xaa" + bytes(16) + os.urandom(96))],
        "expect": (None, None, "smart_home"), "heard": "Tuya smart device",
    },
    "cast speaker": {
        "ip": 19, "mac": "f4:f5:d8:00:00:19", "open": [8009],
        "web": {8008: {"/setup/eureka_info": said(
            name="Kitchen", cast_build_revision="1.56.500000", ssid="LabWifi")}},
        "mdns": [mdns("_googlecast._tcp", "Nest-Mini-0000", 8009, "md=Nest Mini", "fn=Kitchen")],
        "expect": (None, None, None), "firmware": "1.56.500000",
    },
    "tv box": {
        "ip": 20, "mac": "02:11:22:00:00:20", "open": [5555],
        "mdns": [mdns("_androidtvremote2._tcp", "Bedroom TV", 6466)],
        "expect": ("tv", "tv", "tv"),
    },
    "camera": {
        "ip": 21, "mac": "44:19:b6:00:00:21", "open": [554],
        "web": {80: {"/": page("DS-2CD2032 Camera")}}, "wsd": "dn:NetworkVideoTransmitter",
        "expect": ("camera", "camera", "camera"),
    },
    "printer": {
        "ip": 22, "mac": "3c:d9:2b:00:00:22", "open": [631, 9100],
        "mdns": [mdns("_ipp._tcp", "Lab printer", 631, "ty=LaserJet")],
        "expect": ("printer", "printer", "printer"),
    },
    "home server": {
        "ip": 23, "mac": "b8:27:eb:00:00:23", "open": [1883, 2375, 8123],
        "greets": {22: b"SSH-2.0-OpenSSH_9.9\r\n"},
        "mdns": [mdns("_home-assistant._tcp", "Home", 8123, "version=2026.12.1")],
        "expect": (None, None, None), "banner": "SSH-2.0-OpenSSH_9.9",
    },
    "laptop": {
        "ip": 24, "mac": "3c:22:fb:00:00:24", "says": [(("255.255.255.255", 17500), b"{}")],
        "asks": "_googlecast._tcp.local", "expect": (None, None, "computer"),
    },
    "hostile": {
        "ip": 66, "mac": "02:66:66:00:00:66",
        "web": {80: {"/": page("[red]x\x1b[31m" + "A" * 200_000), "/shelly": b"[" * 300_000}},
        "greets": {22: b"SSH\x1b]0;owned\x07" + b"\xff" * 400},
        "mdns": [mdns("_shelly._tcp", "[bold]\x1b[2Jevil\u202e", 80, "gen=\x1b[1m" + "9" * 200)],
        "says": [(iot_wire.COIOT, b"\x5f" + os.urandom(200)), (MDNS, b"\x00" * 11),
                 (SSDP, b"NOTIFY * HTTP/1.1\r\nNT:\x1b[31mupnp\r\n" + b"A: b\r\n" * 200)],
        "expect": (None, None, None),
    },
}  # fmt: skip


# ---- The fakes


def records(kind: str, name: str, port: int, txt: tuple, ip: str) -> bytes:
    """One service's mDNS answer: PTR, SRV, TXT and A."""
    label = name.encode()[:60]
    instance = bytes([len(label)]) + label + lan_wire._encode_name(f"{kind}.local")
    host = lan_wire._encode_name(f"lab-{ip.rpartition('.')[2]}.local")
    packed = b"".join(bytes([len(t.encode()[:250])]) + t.encode()[:250] for t in txt) or b"\0"
    rows = [
        (lan_wire._encode_name(f"{kind}.local"), 12, instance),
        (instance, 33, struct.pack("!HHH", 0, 0, port) + host),
        (instance, 16, packed),
        (host, 1, socket.inet_aton(ip)),
    ]
    out = struct.pack("!HHHHHH", 0, 0x8400, 0, len(rows), 0, 0)
    for owner, number, rdata in rows:
        out += owner + struct.pack("!HHIH", number, 1, 120, len(rdata)) + rdata
    return out


def wsd_answer(kind: str) -> bytes:
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><s:Body><d:ProbeMatches>'
        f"<d:ProbeMatch><d:Types>{kind}</d:Types><d:Scopes>onvif://www.onvif.org/name/LabCam"
        "</d:Scopes></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"
    ).encode()


def hello(kind: str) -> bytes:
    return wsd_answer(kind).replace(b"ProbeMatches", b"Wrap").replace(b"ProbeMatch", b"Hello")


def udp(ip: str, port: int, group: str = "") -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"mv" + ip.split(".")[3].encode())
    sock.bind((group or ip, port))
    if group:
        joined = socket.inet_aton(group) + socket.inet_aton(ip)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, joined)
    return sock


def web(ip: str, port: int, pages: dict[str, bytes]) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = pages.get(self.path)
            self.send_response(200 if body is not None else 404)
            self.end_headers()
            self.wfile.write(body or b"")

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, *_):
            pass  # A scanner that stops reading early is normal.

    threading.Thread(target=Server((ip, port), Handler).serve_forever, daemon=True).start()


def tcp(ip: str, port: int, words: bytes) -> None:
    server = socket.create_server((ip, port))

    def serve():
        while True:
            conn, _ = server.accept()
            try:
                conn.sendall(words)
                conn.settimeout(1)
                conn.recv(100)
            except OSError:
                pass
            conn.close()

    threading.Thread(target=serve, daemon=True).start()


def start(device: dict, selector, announcements: list) -> None:
    ip = f"192.0.2.{device['ip']}"
    pages = {port: dict(paths) for port, paths in device.get("web", {}).items()}
    if "ssdp" in device:
        pages[80]["/d.xml"] = GATEWAY_XML
    for port, paths in pages.items():
        web(ip, port, paths)
    for port in device.get("open", []):
        tcp(ip, port, b"")
    for port, words in device.get("greets", {}).items():
        tcp(ip, port, words)
    for port, answer in device.get("udp", {}).items():
        selector.register(udp(ip, port), selectors.EVENT_READ, lambda data, a=answer: a)
    out = udp(ip, 0)
    for group, packet in device.get("says", []):
        announcements.append((out, group, packet))
    services = device.get("mdns", [])
    if services:
        answers = [records(*service, ip) for service in services]

        def answer_mdns(data):
            asked = lan_wire.dns_asked(data)
            found = [a for a, s in zip(answers, services, strict=True) if s[0] in asked]
            return found

        sock = udp(ip, 5353, MDNS[0])
        selector.register(sock, selectors.EVENT_READ, answer_mdns)
        own = udp(ip, 5353)
        announcements.extend((own, MDNS, a) for a in answers)
    if "asks" in device:
        question = lan_wire.dns_query([(device["asks"], 12)])
        announcements.append((udp(ip, 5353), MDNS, question))
    if "ssdp" in device:
        head = f"ST: {device['ssdp']}\r\nLOCATION: http://{ip}/d.xml\r\nSERVER: lab UPnP/1.0\r\n"
        reply = f"HTTP/1.1 200 OK\r\n{head}\r\n".encode()
        selector.register(
            udp(ip, 1900, SSDP[0]),
            selectors.EVENT_READ,
            lambda data: reply if data.startswith(b"M-SEARCH") else None,
        )
        notice = f"NOTIFY * HTTP/1.1\r\nNT: {device['ssdp']}\r\nNTS: ssdp:alive\r\n\r\n"
        announcements.append((out, SSDP, notice.encode()))
    if "wsd" in device:
        reply = wsd_answer(device["wsd"])
        selector.register(
            udp(ip, 3702, WSD[0]), selectors.EVENT_READ, lambda data: reply * (b"Probe" in data)
        )
        announcements.append((out, WSD, hello(device["wsd"])))


def run(*words: str) -> None:
    subprocess.run(words, check=True, capture_output=True, text=True, timeout=20)


def devices_side() -> None:
    """In the second namespace: one network card per fake, then answer and announce until killed."""
    print("ready", flush=True)
    sys.stdin.readline()
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "set", "wire", "up")
    for key, value in (("arp_ignore", 1), ("arp_announce", 2), ("rp_filter", 0)):
        for place in ("all", "default"):
            Path(f"/proc/sys/net/ipv4/conf/{place}/{key}").write_text(str(value))
    for device in DEVICES.values():
        number = str(device["ip"])
        card, ip = f"mv{number}", f"192.0.2.{number}"
        run("ip", "link", "add", card, "link", "wire", "address", device["mac"], "type", "macvlan",
            "mode", "bridge")  # fmt: skip
        run("ip", "addr", "add", f"{ip}/24", "brd", "192.0.2.255", "dev", card)
        run("ip", "link", "set", card, "up")
        # Each fake answers from its own card, so its own hardware address is on every packet.
        run("ip", "route", "add", NET, "dev", card, "src", ip, "table", number)
        run("ip", "rule", "add", "from", ip, "lookup", number)
    selector, announcements = selectors.DefaultSelector(), []
    for device in DEVICES.values():
        start(device, selector, announcements)
    print("up", flush=True)
    due = time.monotonic() + 1
    while True:
        for key, _ in selector.select(0.2):
            try:
                data, source = key.fileobj.recvfrom(9000)
                answer = key.data(data)
                for packet in answer if isinstance(answer, list) else [answer]:
                    if packet:
                        key.fileobj.sendto(packet, source)
            except OSError:
                pass
        if time.monotonic() > due:
            due = time.monotonic() + 3
            for sock, group, packet in announcements:
                try:
                    sock.sendto(packet, group)
                except OSError:
                    pass


# ---- This machine's side


def record(path: str, stop: threading.Event) -> None:
    """Every frame on the lab's wire, as a pcap file."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind(("lan0", 0))
    sock.settimeout(0.2)
    with open(path, "xb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        while not stop.is_set():
            try:
                frame = sock.recv(65535)
            except TimeoutError:
                continue
            now = time.time()
            size = len(frame)
            out.write(struct.pack("<IIII", int(now), int(now % 1 * 1e6), size, size) + frame)


def check(found: dict, mode: int, problems: list[str]) -> None:
    word = ("plain scan", "deep scan", "listening")[mode]
    for name, device in DEVICES.items():
        got = found.get(f"192.0.2.{device['ip']}")
        want = device["expect"][mode]
        if want == "":
            if got:
                problems.append(f"{word}: {name} was heard, and it announces nothing")
            continue
        if not got:
            if mode < 2 or want:
                problems.append(f"{word}: {name} wasn't found")
            continue
        if want and got["kind"] != want:
            problems.append(f"{word}: {name} is called {got['kind']}, not {want}")
        if device.get("waiting", "") != got["waiting"]:
            problems.append(f"{word}: {name} waiting is {got['waiting']!r}")
        if mode == 1:
            if (model := device.get("model")) and model not in got["models"]:
                problems.append(f"{word}: {name} has no model {model}: {got['models']}")
            if (firmware := device.get("firmware")) and got["firmware"] != firmware:
                problems.append(f"{word}: {name} firmware is {got['firmware']!r}")
            if (banner := device.get("banner")) and banner not in str(got["banners"]):
                problems.append(f"{word}: {name} banner is {got['banners']}")
        if mode == 2 and (heard := device.get("heard")) and heard not in got["models"]:
            problems.append(f"{word}: {name} isn't {heard}: {got['models']}")


# The lab's router has no port forwarding to read, and Athena rightly says so.
NO_MAPS = "recon.network.upnp_maps"


def machine_side(name: str, show: bool, pcap: str, picture: str) -> int:
    from rich.console import Console

    from athena.domains.recon import map_svg, netmap, network
    from athena.tools.recon import cli_network, lan_hear, lan_scan

    child = subprocess.Popen(
        ["unshare", "-n", sys.executable, __file__, "--devices"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    stop = threading.Event()
    try:
        assert child.stdout.readline() == "ready\n"
        run("ip", "link", "add", "lan0", "type", "veth", "peer", "name", "wire", "netns",
            str(child.pid))  # fmt: skip
        run("ip", "link", "set", "lo", "up")
        run("ip", "addr", "add", f"{SCANNER}/24", "brd", "192.0.2.255", "dev", "lan0")
        run("ip", "link", "set", "lan0", "up")
        run("ip", "route", "add", "default", "via", "192.0.2.1")
        Path("/proc/sys/net/ipv4/ping_group_range").write_text("0 0")
        child.stdin.write("go\n")
        child.stdin.flush()
        assert child.stdout.readline() == "up\n", "the fakes didn't start"
        if pcap:
            threading.Thread(target=record, args=(pcap, stop)).start()
        local = network.local()
        item = {"range": NET, "interface": "lan0"}
        problems: list[str] = []
        mode = MODES.index(name)
        if name == "listen":
            data = lan_hear.listen(item, local, 10)
            findings, checks = network.judge_heard(data)
        else:
            data = lan_scan.scan(item, local, 200, 120, deep=name == "deep")
            findings, checks = network.judge(data)
        found = {d["address"]: d for d in network.devices(data)}
        check(found, mode, problems)
        skipped = [c for c in checks if c.status == "failed" and c.id != NO_MAPS]
        problems += [f"{name}: {c.id} failed: {c.reason}" for c in skipped]
        rules = {f.rule.rpartition(".")[2] for f in findings}
        want = {
            "plain": {"waiting"},
            "deep": {"waiting", "no_password", "risky_port"},
            "listen": {"waiting", "heard"},
        }[name]
        problems += [f"{name}: nothing said {rule}" for rule in want - rules]
        said_ = "".join(f.title + f.detail for f in findings)
        for bad in ("\x1b", "\u202e", "LabWifi", "514000"):
            if bad in said_ or bad in json.dumps(data, ensure_ascii=False):
                problems.append(f"{name}: kept {bad!r}")
        print(f"{name}: {len(found)} devices in {data['seconds']} seconds", flush=True)
        if show:
            console = Console(width=100)
            view = cli_network.view(data, findings, checks)
            for part in cli_network.rv.renderables(view, True, False, tip=""):
                console.print(part)
        if picture:
            graph = netmap.merge([network.graph(data)], findings={"network": findings}, names=True)
            Path(picture).write_text(map_svg.html(graph), encoding="utf-8")
        for problem in problems:
            print(f"PROBLEM  {problem}")
        return 1 if problems else 0
    finally:
        stop.set()
        child.kill()
        child.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("--show", action="store_true")
    parser.add_argument("--pcap", default="")
    parser.add_argument("--map", default="")
    parser.add_argument("--inside", default="", help=argparse.SUPPRESS)
    parser.add_argument("--devices", action="store_true", help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.devices:
        devices_side()
    if options.inside:
        return machine_side(options.inside, options.show, options.pcap, options.map)
    # Each mode gets its own closed network, so they can run side by side.
    runs = []
    for mode in MODES:
        words = ["unshare", "-Urn", sys.executable, __file__, "--inside", mode]
        words += ["--show"] if options.show else []
        words += ["--pcap", options.pcap] if options.pcap and mode == "deep" else []
        words += ["--map", options.map] if options.map and mode == "deep" else []
        runs.append(subprocess.Popen(words, stdout=subprocess.PIPE, text=True))
    for run_ in runs:
        print(run_.communicate()[0], end="")
    bad = sum(run_.returncode != 0 for run_ in runs)
    print(f"{bad} of {len(runs)} failed" if bad else "Every check passed.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
