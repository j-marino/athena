"""Reading a packet capture: pcap and pcapng files, and the few protocols that explain a network.

Everything in a capture is untrusted, and captures can be huge. So it's read once, in order, with a
cap on packets, time, and everything remembered, and each parser only reads inside its own packet.
It keeps what explains the network: who talks to whom, names looked up, how long answers take. It
never keeps what was said: a password on the wire is counted, and its text is dropped here.

Nothing is sent, and no name or address in a capture is ever contacted or looked up.
"""

import ipaddress
import os
import stat
import struct
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from pathlib import Path

from athena.tools.recon import lan_hear, lan_scan, lan_wire

MAX_PACKETS, MAX_SECONDS = 2_000_000, 60
MAX_BLOCK = 256 * 1024  # One packet. The largest real ones are 64 KB, or joined by the card.
MAX_HOSTS, MAX_FLOWS, MAX_CONTACTS = 2_000, 40_000, 8_000
MAX_NAMES = 20_000
FIRST_BYTES = 4096  # Kept from each side of a connection, until its start is understood.
LOCAL = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10",
        "192.0.2.0/24",  # Set aside for examples, so the lab and the tests can use it.
    )
)  # fmt: skip
ETHERNET, RAW, LOOP, SLL, SLL2 = 1, (12, 14, 101), (0, 108), 113, 276
HEARD = {5353: "hear_mdns", 1900: "hear_ssdp", 3702: "hear_wsd", 5683: "hear_shelly",
         6666: "hear_tuya", 6667: "hear_tuya", 17500: "hear_programs", 57621: "hear_programs",
         27036: "hear_programs"}  # fmt: skip
PLAIN_LOGIN = {21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP",
               1883: "MQTT"}  # fmt: skip
WEB = frozenset({80, 8000, 8008, 8080, 8081, 8888})
METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")


class BadCapture(ValueError):
    """Why this file can't be read as a capture."""


# ---- The file formats. Each gives (time, link type, frame, its real length).


def packets(path: Path) -> Iterator[tuple[float, int, bytes, int]]:
    """Every packet in a pcap or pcapng file, in order. Ends at the first damaged record."""
    handle = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(handle, "rb", buffering=1 << 20) as file:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise BadCapture("it isn't a normal file")
        head = file.read(4)
        if head == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(file)
        elif head in _MAGIC:
            yield from _pcap(file, *_MAGIC[head])
        elif head[:2] == b"\x1f\x8b" or head == b"\x28\xb5\x2f\xfd":
            raise BadCapture("it's compressed. Unpack it first, with gunzip or unzstd")
        else:
            raise BadCapture("it isn't a pcap or pcapng capture")


_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


class Damaged(Exception):
    """The file stops making sense here. What was read before it still counts."""


def _pcap(file, order: str, unit: float) -> Iterator[tuple[float, int, bytes, int]]:
    head = file.read(20)
    if len(head) < 20:
        raise BadCapture("it ends inside its first header")
    link = struct.unpack(f"{order}I", head[16:20])[0] & 0xFFFF
    unpack = struct.Struct(f"{order}IIII").unpack
    while True:
        record = file.read(16)
        if not record:
            return
        if len(record) < 16:
            raise Damaged
        seconds, part, kept, size = unpack(record)
        if kept > MAX_BLOCK:
            raise Damaged
        frame = file.read(kept)
        if len(frame) < kept:
            raise Damaged
        yield seconds + part * unit, link, frame, size


def _pcapng(file) -> Iterator[tuple[float, int, bytes, int]]:
    """Blocks after the first four bytes, which were already read."""
    order, faces, kind_bytes = "<", [], b"\x0a\x0d\x0d\x0a"
    while kind_bytes:
        if len(kind_bytes) < 4:
            raise Damaged
        if kind_bytes == b"\x0a\x0d\x0d\x0a":
            start = file.read(8)
            order = {b"\x1a\x2b\x3c\x4d": ">", b"\x4d\x3c\x2b\x1a": "<"}.get(start[4:8], "")
            if not order:
                raise Damaged
            faces, used = [], 12
        else:
            start, used = file.read(4), 8
        if len(start) < used - 4:
            raise Damaged
        kind = struct.unpack(f"{order}I", kind_bytes)[0]
        length = struct.unpack(f"{order}I", start[:4])[0]
        if length < used + 4 or length > MAX_BLOCK + 4096 or length % 4:
            raise Damaged
        body = file.read(length - used)
        if len(body) < length - used:
            raise Damaged
        body = body[:-4]
        if kind == 1 and len(body) >= 8:
            if len(faces) < 1000:
                faces.append((struct.unpack(f"{order}H", body[:2])[0], _unit(body[8:], order)))
        elif kind == 6 and len(body) >= 20:
            face, high, low, kept, size = struct.unpack(f"{order}IIIII", body[:20])
            if face < len(faces) and kept <= len(body) - 20:
                link, unit = faces[face]
                yield ((high << 32) | low) * unit, link, body[20 : 20 + kept], size
        elif kind == 3 and len(body) >= 4 and faces:
            size = struct.unpack(f"{order}I", body[:4])[0]
            yield 0.0, faces[0][0], body[4 : 4 + size], size
        kind_bytes = file.read(4)


def _unit(options: bytes, order: str) -> float:
    """What one tick of this interface's clock is worth, in seconds."""
    at = 0
    while at + 4 <= len(options):
        code, size = struct.unpack(f"{order}HH", options[at : at + 4])
        if code == 9 and size == 1 and at + 5 <= len(options):
            value = options[at + 4]
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -min(value, 18)
        if code == 0:
            break
        at += 4 + size + (-size % 4)
    return 1e-6


# ---- Reading what's in them


class _Flow:
    """One TCP connection, seen from its client."""

    __slots__ = ("answered", "asked", "client", "counted", "data", "first", "kind", "last", "login",
                 "next", "port", "refused", "resent", "server", "start", "tries")  # fmt: skip

    def __init__(self, client: str, server: str, port: int, start: float, asked: bool):
        self.client, self.server, self.port, self.start = client, server, port, start
        self.asked = asked  # Its opening SYN is in the capture.
        self.last, self.tries = start, 0
        self.answered = self.refused = False
        self.first = [bytearray(), bytearray()]  # From the client, from the server.
        self.next: list[int | None] = [None, None]
        self.data, self.resent = [0, 0], [0, 0]
        self.kind = self.login = ""
        self.counted = 0


class Reader:
    """Adds packets up into plain data for `athena.domains.recon.packets` to judge."""

    def __init__(self):
        self.count = self.bytes = self.odd = self.dropped = 0
        self.start = self.end = None
        self.hosts: dict[str, dict] = {}
        self.arp: dict[str, dict] = {}
        self.sweeps: dict[str, set] = {}
        self.dhcp: dict[str, dict] = {}
        self.routers6: dict[str, dict] = {}
        self.flows: OrderedDict[tuple, _Flow] = OrderedDict()
        self.udp: OrderedDict[tuple, float] = OrderedDict()
        self.contacts: dict[tuple, dict] = {}
        self.names: dict[str, str] = {}
        self.asked: dict[tuple, tuple] = {}
        self.dns: dict[str, dict] = {}
        self.odd_names: dict[tuple, dict] = {}
        self.tried: dict[str, dict] = {}
        self.logins: dict[tuple, int] = {}
        self.tls: dict[tuple, int] = {}
        self.mix: dict[str, int] = {}
        self.outside_by_mac: dict[str, set] = {}
        self._place: dict[bytes, tuple[str, bool, bool]] = {}
        self._links = set()

    # -- Frames

    def add(self, when: float, link: int, frame: bytes, size: int) -> None:
        self.count += 1
        self.bytes += size
        if when:
            self.start = when if self.start is None else min(self.start, when)
            self.end = when if self.end is None else max(self.end, when)
        self._links.add(link)
        try:
            self._frame(when, link, frame, size)
        except (struct.error, IndexError, ValueError, lan_wire.BadPacket):
            self.odd += 1

    def _frame(self, when: float, link: int, frame: bytes, size: int) -> None:
        mac = b""
        if link == ETHERNET:
            mac, kind, at = frame[6:12], (frame[12] << 8) | frame[13], 14
            while kind in (0x8100, 0x88A8) and at < 30:
                kind, at = (frame[at + 2] << 8) | frame[at + 3], at + 4
        elif link in RAW:
            kind, at = 0x86DD if frame[0] >> 4 == 6 else 0x0800, 0
        elif link in LOOP:
            kind, at = 0x86DD if frame[4] >> 4 == 6 else 0x0800, 4
        elif link == SLL:
            mac = frame[6:12] if frame[4:6] == b"\0\x06" else b""
            kind, at = (frame[14] << 8) | frame[15], 16
        elif link == SLL2:
            mac = frame[12:18] if frame[11] == 6 else b""
            kind, at = (frame[0] << 8) | frame[1], 20
        else:
            self.odd += 1
            return
        if kind == 0x0800:
            self._ip4(when, mac, frame, at, size)
        elif kind == 0x86DD:
            self._ip6(when, mac, frame, at, size)
        elif kind == 0x0806:
            self._arp(when, frame, at)
        else:
            self._mixed("other", size)

    def _where(self, raw: bytes) -> tuple[str, bool, bool]:
        """An address as text, whether it's on a private network, and whether it's one device."""
        known = self._place.get(raw)
        if known is None:
            ip = ipaddress.ip_address(raw)
            one = not (
                ip.is_multicast or ip.is_unspecified or raw[-1:] == b"\xff" * (len(raw) == 4)
            )
            near = any(ip.version == n.version and ip in n for n in LOCAL)
            known = (str(ip), near, one)
            if len(self._place) < 100_000:
                self._place[raw] = known
        return known

    def _host(self, address: str, mac: bytes = b"") -> dict | None:
        host = self.hosts.get(address)
        if host is None:
            if len(self.hosts) >= MAX_HOSTS:
                self.dropped += 1
                return None
            host = self.hosts[address] = {"ports": [], "sent": 0, "got": 0}
        if mac and "mac" not in host and not mac[0] & 1:
            host["mac"] = mac.hex(":")
        return host

    def _ip4(self, when, mac, frame, at, size) -> None:
        first, _tos, total, _id, fragment, _ttl, protocol = struct.unpack_from(
            "!BBHHHBB", frame, at
        )
        if first >> 4 != 4:
            raise ValueError
        header = (first & 15) * 4
        source, target = frame[at + 12 : at + 16], frame[at + 16 : at + 20]
        length = (total or len(frame) - at) - header
        end = min(len(frame), at + header + length)
        later = bool(fragment & 0x1FFF)
        self._carried(when, mac, source, target, protocol, frame[at + header : end], length, size,
                      later)  # fmt: skip

    def _ip6(self, when, mac, frame, at, size) -> None:
        length, kind = struct.unpack_from("!HB", frame, at + 4)
        source, target = frame[at + 8 : at + 24], frame[at + 24 : at + 40]
        if len(target) < 16:
            raise ValueError
        body, later = at + 40, False
        for _ in range(8):
            if kind not in (0, 43, 44, 60):
                break
            if kind == 44:
                later = bool(struct.unpack_from("!H", frame, body + 2)[0] & 0xFFF8)
                step = 8
            else:
                step = 8 + frame[body + 1] * 8
            kind, body, length = frame[body], body + step, length - step
        self._carried(when, mac, source, target, kind, frame[body : at + 40 + 65535],
                      max(length, 0) or len(frame) - body, size, later)  # fmt: skip

    def _carried(self, when, mac, source, target, protocol, body, length, size, later) -> None:
        here, near, one = self._where(source)
        there, near_to, one_to = self._where(target)
        if near and one:
            if host := self._host(here, mac):
                host["sent"] += size
        elif one and mac and not mac[0] & 1:
            # Who hands over packets from the internet: that's the router.
            seen = self.outside_by_mac.setdefault(mac.hex(":"), set())
            if len(seen) < 200 and len(self.outside_by_mac) < 200:
                seen.add(here)
        if near_to and one_to and (host := self._host(there)):
            host["got"] += size
        if later:
            self._mixed("other", size)
        elif protocol == 6 and len(body) >= 20:
            self._tcp(when, here, there, near, near_to, body, length, size)
        elif protocol == 17 and len(body) >= 8:
            self._udp(when, here, there, near, near_to, one_to, body, size)
        elif protocol == 58 and body[:1] == b"\x86" and len(body) >= 16:
            lifetime = struct.unpack_from("!H", body, 6)[0]
            if lifetime and len(self.routers6) < 50:
                self.routers6.setdefault(here, {"mac": mac.hex(":")})
            self._mixed("network upkeep", size)
        elif protocol in (1, 2, 58):
            self._mixed("network upkeep", size)
        else:
            self._mixed({47: "VPN", 50: "VPN", 51: "VPN"}.get(protocol, "other"), size)

    def _mixed(self, kind: str, size: int) -> None:
        self.mix[kind] = self.mix.get(kind, 0) + size

    def _arp(self, when, frame, at) -> None:
        self._mixed("network upkeep", len(frame))
        if frame[at + 2 : at + 6] != b"\x08\x00\x06\x04":
            return
        mac, source = frame[at + 8 : at + 14], frame[at + 14 : at + 18]
        target = frame[at + 24 : at + 28]
        if len(target) < 4 or mac[0] & 1:
            return
        here, near, one = self._where(source)
        if not (near and one):
            return
        self._host(here, mac)
        name = mac.hex(":")
        claim = self.arp.get(here)
        if claim is None:
            if len(self.arp) >= MAX_HOSTS:
                return
            claim = self.arp[here] = {"macs": {}, "last": name, "changes": 0}
        if name in claim["macs"] or len(claim["macs"]) < 10:
            claim["macs"][name] = claim["macs"].get(name, 0) + 1
        if claim["last"] != name:
            claim["last"], claim["changes"] = name, claim["changes"] + 1
        if frame[at + 7] == 1 and target != source:
            wanted = self.sweeps.setdefault(here, set()) if len(self.sweeps) < 500 else set()
            if len(wanted) < 1000:
                wanted.add(target)

    # -- Conversations

    def _contact(self, client, server, port, proto, near_server) -> dict | None:
        """What one device exchanged with one place, added up over every connection."""
        key = (client, server, port, proto)
        found = self.contacts.get(key)
        if found is None:
            if len(self.contacts) >= MAX_CONTACTS:
                self.dropped += 1
                return None
            found = self.contacts[key] = {"up": 0, "down": 0, "starts": [], "count": 0, "waits": [],
                                          "near": near_server}  # fmt: skip
        return found

    def _started(self, contact: dict | None, when: float) -> None:
        if contact is not None:
            contact["count"] += 1
            if len(contact["starts"]) < 400:
                contact["starts"].append(round(when, 3))

    def _tcp(self, when, here, there, near, near_to, body, length, size) -> None:
        sport, dport, seq, _ack, offset, flags = struct.unpack_from("!HHIIBB", body)
        header = (offset >> 4) * 4
        amount = max(0, length - header)
        payload = body[header : header + amount]
        syn, ack, rst = flags & 2, flags & 16, flags & 4
        key = (here, sport, there, dport)
        flow, side = self.flows.get(key), 0
        if flow is None:
            flow, side = self.flows.get((there, dport, here, sport)), 1
        if flow is None or (syn and not ack and side == 0 and flow.answered):
            if len(self.flows) >= MAX_FLOWS:
                # The oldest goes. It's already added up, apart from its last state.
                self._finish(self.flows.popitem(last=False)[1])
            client_sent = (syn and not ack) or (not syn and sport > dport)
            side = 0 if client_sent else 1
            a, b = (here, there), (there, here)
            client, server = a if client_sent else b
            port = dport if client_sent else sport
            flow = _Flow(client, server, port, when, bool(syn and not ack))
            old = self.flows.pop(key, None) or self.flows.pop((there, dport, here, sport), None)
            if old:
                self._finish(old)
            self.flows[key if client_sent else (there, dport, here, sport)] = flow
            near_server = near_to if client_sent else near
            contact = self._contact(client, server, port, "tcp", near_server)
            self._started(contact, when)
        else:
            contact = self.contacts.get((flow.client, flow.server, flow.port, "tcp"))
        flow.last = when
        if contact is not None:
            contact["up" if side == 0 else "down"] += size
        if syn and not ack:
            flow.tries += 1
            flow.next[0] = (seq + 1) & 0xFFFFFFFF
            flow.start = when if flow.tries == 1 else flow.start
            self._try(flow.client, flow.server, flow.port)
        elif syn:
            if flow.asked and flow.tries == 1 and not flow.answered and contact is not None:
                if len(contact["waits"]) < 200 and when >= flow.start:
                    contact["waits"].append(round(when - flow.start, 4))
            flow.answered = True
            flow.next[1] = (seq + 1) & 0xFFFFFFFF
            if self._near(flow.server) and (host := self._host(flow.server)):
                if flow.port not in host["ports"] and len(host["ports"]) < 200:
                    host["ports"].append(flow.port)
        elif rst and side == 1 and not flow.answered and flow.asked:
            flow.refused = True
        if amount > 1:
            flow.data[side] += 1
            expected = flow.next[side]
            ahead = 0 if expected is None else (seq - expected) & 0xFFFFFFFF
            if expected is not None and ahead >= 0x80000000 and not syn:
                flow.resent[side] += 1
            else:
                if ahead == 0 and len(flow.first[side]) < FIRST_BYTES and payload:
                    flow.first[side] += payload[: FIRST_BYTES - len(flow.first[side])]
                flow.next[side] = (seq + amount) & 0xFFFFFFFF
            self._understand(flow, side, payload)
        self._mixed(_MIX.get(flow.kind) or _by_port(flow.port), size)

    def _near(self, address: str) -> bool:
        return self._where(ipaddress.ip_address(address).packed)[1]

    def _try(self, client, server, port) -> None:
        if len(self.tried) >= 1000 and client not in self.tried:
            return
        places = self.tried.setdefault(client, {})
        if server in places or len(places) < 1000:
            ports = places.setdefault(server, set())
            if len(ports) < 1000:
                ports.add(port)

    def _understand(self, flow: _Flow, side: int, payload: bytes) -> None:
        """What a connection is, from how it starts. Passwords are noticed and never kept."""
        start = flow.first[0]
        if not flow.kind and start:
            if start[:2] == b"\x16\x03":
                flow.kind = "tls"
            elif bytes(start[:8]).startswith(METHODS):
                flow.kind = "http"
            elif start[:4] == b"SSH-":
                flow.kind = "ssh"
            elif flow.port in PLAIN_LOGIN:
                flow.kind = "plain"
        if flow.kind == "tls" and flow.counted < 3:
            if not flow.counted & 1 and (said := client_hello(bytes(start))):
                flow.counted |= 1
                if said["name"]:
                    self._name(flow.server, said["name"])
            if not flow.counted & 2 and (version := server_hello(bytes(flow.first[1]))):
                flow.counted |= 2
                key = (flow.client, flow.server, flow.port, version)
                if key in self.tls or len(self.tls) < MAX_CONTACTS:
                    self.tls[key] = self.tls.get(key, 0) + 1
        elif flow.kind == "http" and side == 0:
            if flow.data[0] == 1 and (name := _header(payload, b"host")):
                self._name(flow.server, name.partition(":")[0])
            if b"uthorization: Basic " in payload or b"uthorization: basic " in payload:
                self._login(flow, "HTTP")
            elif payload.startswith(b"POST ") or flow.login == "form":
                flow.login = flow.login or "form"
                text = payload.lower()
                if b"password=" in text or b"passwd=" in text or b'"password"' in text:
                    self._login(flow, "HTTP")
        elif flow.kind == "plain" and side == 0 and flow.login != "done":
            name = PLAIN_LOGIN[flow.port]
            upper = bytes(start[:512]).upper()
            if (
                (name in ("FTP", "POP3") and b"PASS " in upper)
                or (name == "IMAP" and b" LOGIN " in upper)
                or (name == "SMTP" and b"AUTH " in upper)
                or (name == "MQTT" and mqtt_password(bytes(start)))
                or (name == "Telnet" and flow.data[0] >= 3)
            ):
                self._login(flow, name)

    def _login(self, flow: _Flow, name: str) -> None:
        if flow.login != "done":
            flow.login = "done"
            key = (flow.client, flow.server, flow.port, name)
            if key in self.logins or len(self.logins) < 1000:
                self.logins[key] = self.logins.get(key, 0) + 1

    def _name(self, address: str, name: str) -> None:
        name = lan_wire.clean(name, 100).rstrip(".").casefold()
        if name and "." in name and len(self.names) < MAX_NAMES and not _is_address(name):
            self.names[address] = name

    def _finish(self, flow: _Flow) -> None:
        contact = self.contacts.get((flow.client, flow.server, flow.port, "tcp"))
        if contact is None:
            return
        if flow.kind:
            contact["kind"] = flow.kind
        for key, value in (
            ("data", sum(flow.data)),
            ("resent", sum(flow.resent)),
            ("silent", int(flow.asked and not flow.answered and not flow.refused)),
            ("refused", int(flow.refused)),
        ):
            contact[key] = contact.get(key, 0) + value

    # -- UDP

    def _udp(self, when, here, there, near, near_to, one_to, body, size) -> None:
        sport, dport = struct.unpack_from("!HH", body)
        payload = body[8:]
        low = min(sport, dport)
        if 53 in (sport, dport):
            self._mixed("names (DNS)", size)
            self._dns(when, here, there, sport, dport, payload)
            return
        if low in (67, 68):
            self._mixed("network upkeep", size)
            self._dhcp(here, payload)
            return
        step = HEARD.get(dport)
        if step and not one_to or (step and sport == dport):
            self._mixed("announcements", size)
            if near and (host := self._host(here)):
                lan_hear.keep(host, step, dport, payload)
            return
        if not one_to:
            self._mixed("announcements", size)
            return
        # Whoever spoke first is the client, unless the ports say otherwise.
        key, back = (here, sport, there, dport), (there, dport, here, sport)
        if back in self.udp:
            client, server, port, side, near_server = there, here, sport, "down", near
            key = back
        else:
            client, server, port, side, near_server = here, there, dport, "up", near_to
            if key not in self.udp and sport < 1024 <= dport:
                client, server, port, side, near_server = there, here, sport, "down", near
                key = back
        contact = self._contact(client, server, port, "udp", near_server)
        if key not in self.udp:
            if len(self.udp) >= MAX_FLOWS:
                self.udp.popitem(last=False)
            self._started(contact, when)
        elif when - self.udp[key] > 30:
            self._started(contact, when)  # The same ports again after a rest: a new contact.
        self.udp[key] = when
        if contact is not None:
            contact[side] += size
        if port == 161 and side == "up" and snmp_open(payload):
            key = (client, server, port, "SNMP")
            if key in self.logins or len(self.logins) < 1000:
                self.logins[key] = self.logins.get(key, 0) + 1
        self._mixed(_by_port(port, udp=True), size)

    def _dns(self, when, here, there, sport, dport, payload) -> None:
        if len(payload) < 12:
            return
        number, flags, questions = struct.unpack_from("!HHH", payload)
        if not questions:
            return
        name, at = lan_wire._read_name(payload, 12)
        kind = struct.unpack_from("!H", payload, at)[0]
        if not flags & 0x8000:
            if dport != 53:
                return
            server = self._resolver(there)
            key = (here, sport, number)
            if key in self.asked:
                return  # Asked again. The wait is counted from the first time.
            if server is None or len(self.asked) >= MAX_FLOWS:
                self.dropped += 1
                return
            self.asked[key] = (when, there)
            server["asked"] += 1
            self._odd_name(here, name, kind)
            return
        server = self._resolver(here)
        began = self.asked.pop((there, dport, number), None)
        if server is None:
            return
        if began:
            server["answered"] += 1
            if len(server["waits"]) < 2000:
                server["waits"].append(round(max(0.0, when - began[0]), 4))
        code = flags & 15
        if code == 3:
            server["missing"] += 1
        elif code:
            server["failed"] += 1
        for record in lan_wire.dns_records(payload):
            if record["type"] in ("A", "AAAA"):
                self._name(record["data"], name)

    def _resolver(self, address: str) -> dict | None:
        if address not in self.dns and len(self.dns) >= 200:
            return None
        return self.dns.setdefault(
            address, {"asked": 0, "answered": 0, "missing": 0, "failed": 0, "waits": []}
        )

    def _odd_name(self, client: str, name: str, kind: int) -> None:
        """Many long, one-off names under one domain is how data is hidden in lookups."""
        labels = name.split(".")
        if len(labels) < 3:
            return
        base = ".".join(labels[-2:]).casefold()
        long = max(len(label) for label in labels[:-2])
        key = (client, lan_wire.clean(base, 80))
        if key not in self.odd_names and len(self.odd_names) >= 5000:
            return
        seen = self.odd_names.setdefault(key, {"names": set(), "long": 0, "text": 0})
        digest = hash(name)
        if digest not in seen["names"] and len(seen["names"]) < 1000:
            seen["names"].add(digest)
            seen["long"] += long >= 30
            seen["text"] += kind in (10, 16)

    def _dhcp(self, here: str, payload: bytes) -> None:
        if len(payload) < 241 or payload[236:240] != b"\x63\x82\x53\x63":
            return
        mac, offered = payload[28:34].hex(":"), payload[16:20]
        options, at = {}, 240
        while at + 1 < len(payload) and payload[at] != 255 and len(options) < 60:
            if payload[at] == 0:
                at += 1
                continue
            size = payload[at + 1]
            options.setdefault(payload[at], payload[at + 2 : at + 2 + size])
            at += 2 + size
        kind = options.get(53, b"")
        if payload[0] == 1:
            client = self.dhcp.setdefault(mac, {}) if len(self.dhcp) < MAX_HOSTS else {}
            for code, name in ((12, "name"), (60, "vendor")):
                if code in options:
                    client[name] = lan_wire.clean(options[code].decode("utf-8", "replace"), 60)
            if len(options.get(50, b"")) == 4:
                client["address"] = str(ipaddress.IPv4Address(options[50]))
        elif kind in (b"\x02", b"\x05"):
            server = options.get(54, b"")
            name = str(ipaddress.IPv4Address(server)) if len(server) == 4 else here
            if len(self.dhcp) < MAX_HOSTS:
                self.dhcp.setdefault(mac, {})["address"] = str(ipaddress.IPv4Address(offered))
                servers = self.dhcp.setdefault("servers", {})
                if name in servers or len(servers) < 20:
                    servers[name] = servers.get(name, 0) + 1

    # -- The end

    def _router(self) -> str:
        """The hardware address most far-away senders arrive through. "" if two tie."""
        counts = sorted(((len(s), m) for m, s in self.outside_by_mac.items()), reverse=True)
        if not counts or (len(counts) > 1 and counts[0][0] == counts[1][0]):
            return ""
        return counts[0][1]

    def _public_here(self, router: str) -> None:
        """Public IPv6 addresses that devices here use themselves, rather than reach."""
        moved: dict[str, list[int]] = {}
        for (client, server, _port, _kind), row in self.contacts.items():
            for address, out, back in ((client, "up", "down"), (server, "down", "up")):
                sums = moved.setdefault(address, [0, 0])
                sums[0] += row[out]
                sums[1] += row[back]
        for mac, addresses in self.outside_by_mac.items():
            if not router or mac == router:
                continue
            for address in (a for a in addresses if ":" in a):
                if host := self._host(address):
                    host["mac"] = mac
                    host["sent"], host["got"] = moved.get(address, (0, 0))

    def result(self) -> dict:
        """Everything as plain JSON data."""
        for flow in self.flows.values():
            self._finish(flow)
        end = self.end or 0.0
        for when, server in self.asked.values():
            if end - when > 3 and server in self.dns:
                self.dns[server]["silent"] = self.dns[server].get("silent", 0) + 1
        servers = self.dhcp.pop("servers", {})
        by_mac = {host.get("mac"): host for host in self.hosts.values() if host.get("mac")}
        for mac, said in self.dhcp.items():
            host = self.hosts.get(said.get("address", "")) or by_mac.get(mac)
            if host is not None:
                host.setdefault("mac", mac)
                host["dhcp"] = {k: v for k, v in said.items() if k != "address"}
                if said.get("name"):
                    hosts = host.setdefault("mdns", lan_scan.empty_mdns())["hosts"]
                    if said["name"] not in hosts:
                        hosts.append(said["name"])
        router = self._router()
        self._public_here(router)
        gateway = [a for a, h in self.hosts.items() if router and h.get("mac") == router]
        gateway = [a for a in gateway if ":" not in a] or gateway
        return {
            "packets": self.count,
            "bytes": self.bytes,
            "odd": self.odd,
            "dropped": self.dropped,
            "seconds": round((self.end or 0) - (self.start or 0), 1),
            "links": sorted(self._links),
            "gateway": gateway[0] if gateway else "",
            "hosts": self.hosts,
            "arp": {ip: c for ip, c in self.arp.items() if len(c["macs"]) > 1},
            "sweeps": {ip: len(t) for ip, t in self.sweeps.items() if len(t) >= 20},
            "dhcp_servers": servers,
            "routers6": self.routers6,
            "contacts": [
                {"client": c, "server": s, "port": p, "proto": kind, "name": self.names.get(s, ""),
                 **row} for (c, s, p, kind), row in self.contacts.items()
            ],
            "dns": self.dns,
            "odd_names": [
                {"client": c, "domain": d, "count": len(v["names"]), "long": v["long"],
                 "text": v["text"]}
                for (c, d), v in self.odd_names.items() if v["long"] >= 20
            ],
            "tried": {
                client: {server: sorted(ports) for server, ports in places.items()}
                for client, places in self.tried.items()
                if len(places) >= 20 or any(len(ports) >= 15 for ports in places.values())
            },
            "logins": [
                {"client": c, "server": s, "port": p, "how": how, "times": n}
                for (c, s, p, how), n in self.logins.items()
            ],
            "tls": [
                {"client": c, "server": s, "port": p, "version": v, "times": n,
                 "name": self.names.get(s, "")}
                for (c, s, p, v), n in self.tls.items()
            ],
            "mix": self.mix,
        }  # fmt: skip


_MIX = {"tls": "encrypted web and apps", "http": "plain web", "ssh": "SSH", "plain": "plain logins"}


def _by_port(port: int, udp: bool = False) -> str:
    if port in (443, 8443, 853, 993, 995, 465, 5223, 8883):
        return "encrypted web and apps"
    if udp:
        return {123: "network upkeep", 51820: "VPN", 41641: "VPN", 1194: "VPN", 500: "VPN",
                4500: "VPN", 3478: "calls"}.get(port, "other")  # fmt: skip
    if port in WEB:
        return "plain web"
    return {22: "SSH", 53: "names (DNS)"}.get(port, "other")


def _is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        return False
    return True


def _header(payload: bytes, name: bytes) -> str:
    for line in payload[:2048].split(b"\r\n")[1:40]:
        key, colon, value = line.partition(b":")
        if colon and key.strip().lower() == name:
            return value.strip().decode("ascii", "replace")
    return ""


VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2",
            0x0304: "TLS 1.3"}  # fmt: skip


def client_hello(data: bytes) -> dict | None:
    """The site's name from a TLS hello. None until all of it has arrived, or if it isn't one."""
    found = _hello(data, 1)
    if found is None:
        return None
    body, at = found
    at += 1 + body[at]  # Session id.
    at += 2 + struct.unpack_from("!H", body, at)[0]  # Ciphers.
    at += 1 + body[at]  # Compression.
    name = ""
    for kind, value in _extensions(body, at):
        if kind == 0 and len(value) > 5 and value[2] == 0:
            size = struct.unpack_from("!H", value, 3)[0]
            name = value[5 : 5 + size].decode("ascii", "replace")
    return {"name": name}


def server_hello(data: bytes) -> str:
    """The TLS version a server chose, or ""."""
    found = _hello(data, 2)
    if found is None:
        return ""
    body, at = found
    version = struct.unpack_from("!H", body, 0)[0]
    at += 1 + body[at] + 3
    for kind, value in _extensions(body, at):
        if kind == 43 and len(value) == 2:
            version = struct.unpack("!H", value)[0]
    return VERSIONS.get(version, "")


def _hello(data: bytes, kind: int) -> tuple[bytes, int] | None:
    """A hello message's body, joined from its TLS records, and where its session id starts."""
    joined, at = b"", 0
    while at + 5 <= len(data) and data[at] == 0x16:
        size = struct.unpack_from("!H", data, at + 3)[0]
        joined += data[at + 5 : at + 5 + size]
        at += 5 + size
    if len(joined) < 40 or joined[0] != kind:
        return None
    size = int.from_bytes(joined[1:4], "big")
    return (joined[4 : 4 + size], 34) if len(joined) >= 4 + size else None


def _extensions(body: bytes, at: int) -> Iterator[tuple[int, bytes]]:
    at += 2
    for _ in range(100):
        if at + 4 > len(body):
            return
        kind, size = struct.unpack_from("!HH", body, at)
        yield kind, body[at + 4 : at + 4 + size]
        at += 4 + size


def mqtt_password(data: bytes) -> bool:
    """Whether an MQTT CONNECT carries a password. The password isn't read."""
    if len(data) < 12 or data[0] != 0x10:
        return False
    at = 1
    while at < 5 and data[at] & 0x80:
        at += 1
    at += 1
    size = struct.unpack_from("!H", data, at)[0] if at + 2 <= len(data) else 99
    flags = at + 2 + size + 1
    return size <= 6 and flags < len(data) and bool(data[flags] & 0x40)


def snmp_open(data: bytes) -> bool:
    """SNMP version 1 or 2c, whose community name works as an unencrypted password."""
    at = 2 if len(data) > 1 and not data[1] & 0x80 else 2 + (data[1] & 0x7F if len(data) > 1 else 0)
    return data[:1] == b"\x30" and data[at : at + 2] == b"\x02\x01" and data[at + 2 : at + 3] in (
        b"\0", b"\1",
    )  # fmt: skip


def read(
    path: Path,
    *,
    makers: Callable[[set], dict],
    clock: Callable[[], float] = time.monotonic,
    limit: int = MAX_PACKETS,
) -> dict:
    """Read a capture file once, within the caps. Raises BadCapture or OSError."""
    reader, stopped, began = Reader(), "", clock()
    try:
        for when, link, frame, size in packets(path):
            reader.add(when, link, frame, size)
            if reader.count >= limit:
                stopped = "packets"
                break
            if not reader.count % 4096 and clock() - began > MAX_SECONDS:
                stopped = "time"
                break
    except Damaged:
        stopped = "damaged"
    except KeyboardInterrupt:
        stopped = "interrupted"
    data = reader.result()
    data["stopped"] = stopped
    named = makers({h["mac"] for h in data["hosts"].values() if h.get("mac")})
    for host in data["hosts"].values():
        host["maker"] = named.get(host.get("mac"), "")
    return data
