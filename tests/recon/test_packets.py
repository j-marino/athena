"""Packet captures: both file formats, what's read from them, and what's said about it.

Every capture here is made up, packet by packet. Nothing is sent, and no real address is used.
"""

import json
import random
import socket
import struct
import xml.etree.ElementTree as ET

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import network, packets, talk_svg
from athena.tools.recon import cli_packets, lan_wire, packet_wire

PC, TV, ROUTER, WEB = "192.168.7.10", "192.168.7.20", "192.168.7.1", "203.0.113.5"
MACS = {PC: "3c22fb000010", TV: "3cd92b000020", ROUTER: "e0286d000001", WEB: "e0286d000001"}


def ip(raw: str) -> bytes:
    return socket.inet_aton(raw)


def mac(address: str) -> bytes:
    far = address.startswith("203.")  # Everything far away comes through the router.
    return bytes.fromhex(
        MACS[ROUTER] if far else MACS.get(address, "02aabb" + ip(address)[1:].hex())
    )


def frame(source: str, target: str, protocol: int, body: bytes) -> bytes:
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, protocol, 0)
    return mac(target) + mac(source) + b"\x08\x00" + head + ip(source) + ip(target) + body


def udp(source, sport, target, dport, body=b"") -> bytes:
    return frame(source, target, 17, struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body)


def tcp(source, sport, target, dport, flags, seq=0, body=b"") -> bytes:
    head = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 1000, 0, 0)
    return frame(source, target, 6, head + body)


def arp(source: str, hardware: str, target: str, asks: bool = False) -> bytes:
    raw = bytes.fromhex(hardware)
    return (
        b"\xff" * 6 + raw + b"\x08\x06" + b"\0\1\x08\0\6\4" + (b"\0\1" if asks else b"\0\2")
        + raw + ip(source) + b"\0" * 6 + ip(target)
    )  # fmt: skip


SYN, ACK, RST = 2, 16, 4


def talk(
    server: str, port: int, *words: bytes, client=PC, sport=50000, at=0.0, wait=0.02, reply=b""
):
    """A whole connection: opened after `wait`, then what the client says, then an answer."""
    out = [
        (at, tcp(client, sport, server, port, SYN, 100)),
        (at + wait, tcp(server, port, client, sport, SYN | ACK, 900)),
    ]
    seq = 101
    for number, body in enumerate(words):
        out.append(
            (at + wait + 0.01 * (number + 1), tcp(client, sport, server, port, ACK, seq, body))
        )
        seq += len(body)
    if reply:
        out.append((at + wait + 0.5, tcp(server, port, client, sport, ACK, 901, reply)))
    return out


def pcap(rows, order="<", magic=0xA1B2C3D4, link=1, unit=1_000_000) -> bytes:
    out = bytearray(struct.pack(f"{order}IHHiIII", magic, 2, 4, 0, 0, 65535, link))
    for when, body in rows:
        when += 1_800_000_000
        part = round(when % 1 * unit) % unit
        out += struct.pack(f"{order}IIII", int(when), part, len(body), len(body)) + body
    return bytes(out)


def pcapng(rows, order="<", resolution=6) -> bytes:
    def block(kind, body):
        body += bytes(-len(body) % 4)
        size = struct.pack(f"{order}I", len(body) + 12)
        return struct.pack(f"{order}I", kind) + size + body + size

    out = block(0x0A0D0D0A, struct.pack(f"{order}IHHq", 0x1A2B3C4D, 1, 0, -1))
    option = struct.pack(f"{order}HHB3xHH", 9, 1, resolution, 0, 0)
    out += block(1, struct.pack(f"{order}HHI", 1, 0, 65535) + option)
    for when, body in rows:
        ticks = round((when + 1_800_000_000) * 10**resolution)
        head = struct.pack(
            f"{order}IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(body), len(body)
        )
        out += block(6, head + body)
    return out


@pytest.fixture
def capture(tmp_path):
    def make(rows, write=pcap, **how):
        path = tmp_path / "x.pcap"
        path.write_bytes(rows if isinstance(rows, bytes) else write(rows, **how))
        return path

    return make


def read(path, **how) -> dict:
    data = packet_wire.read(path, makers=lambda found: dict.fromkeys(found, ""), **how)
    return json.loads(json.dumps(data))  # It must stay plain data.


@pytest.fixture
def judged(capture):
    def run(rows) -> dict:
        findings, _checks = packets.judge(read(capture(rows)))
        found: dict = {}
        for f in findings:
            found.setdefault(f.rule.removeprefix("recon.packets."), f)  # The busiest device first.
        return found

    return run


# ---- The files


@pytest.mark.parametrize(
    ("write", "how"),
    [
        (pcap, {}), (pcap, {"order": ">"}),
        (pcap, {"magic": 0xA1B23C4D, "unit": 1_000_000_000}),
        (pcapng, {}), (pcapng, {"order": ">"}), (pcapng, {"resolution": 9}),
    ],
)  # fmt: skip
def test_every_format_reads_the_same(capture, write, how):
    data = read(capture(talk(WEB, 443, b"x" * 50), write, **how))
    contact = data["contacts"][0]
    assert data["packets"] == 3 and contact["count"] == 1 and data["stopped"] == ""
    assert contact["waits"][0] == pytest.approx(0.02, abs=0.001)


@pytest.mark.parametrize("link", [101, 113, 276, 0])
def test_captures_without_ethernet_say_what_they_cant_show(capture, link):
    front = {101: b"", 0: b"\2\0\0\0", 113: bytes(14) + b"\x08\0", 276: b"\x08\0" + bytes(18)}[link]
    rows = [(at, front + body[14:]) for at, body in talk(WEB, 443, b"x" * 9)]
    data = read(capture(rows, link=link))
    assert data["contacts"][0]["server"] == WEB and not data["odd"]
    _findings, checks = packets.judge(data)
    hardware = next(c for c in checks if c.id.endswith(".hardware"))
    assert hardware.status == "skipped"


@pytest.mark.parametrize(
    ("raw", "why"),
    [(b"", "isn't a pcap"), (b"hello world", "isn't a pcap"), (b"\x1f\x8b\x08\0", "compressed"),
     (b"\xd4\xc3\xb2\xa1\2", "first header")],
)  # fmt: skip
def test_other_files_are_refused(capture, raw, why):
    with pytest.raises(packet_wire.BadCapture, match=why):
        read(capture(raw))


def test_a_pipe_is_refused_without_waiting(tmp_path):
    import os

    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(packet_wire.BadCapture, match="normal file"):
        read(tmp_path / "pipe")


@pytest.mark.parametrize("write", [pcap, pcapng])
def test_a_cut_file_is_read_up_to_the_cut(capture, write):
    whole = write(talk(WEB, 443, b"x" * 50))
    data = read(capture(whole[:-9]))
    assert data["packets"] == 2 and data["stopped"] == "damaged"
    _f, checks = packets.judge(data)
    assert checks[0].status == "failed" and "cut short" in checks[0].reason


def test_it_stops_at_its_limits(capture):
    rows = [(n / 100, udp(PC, 4000, WEB, 9000, b"x")) for n in range(50)]
    assert read(capture(rows), limit=10)["stopped"] == "packets"


@pytest.mark.parametrize("seed", range(6))
def test_damaged_packets_never_raise(capture, seed):
    """Random bytes are changed everywhere but in the record headers."""
    chance = random.Random(seed)
    rows = [*talk(WEB, 443, hello("a.example")), *talk(ROUTER, 21, b"USER a\r\n", b"PASS b\r\n"),
            (1, arp(PC, MACS[PC], TV)), *dns_pair("x.example", WEB), (2, dhcp(ROUTER)),
            (3, udp(TV, 5353, "224.0.0.251", 5353, lan_wire.dns_query([("_a._tcp", 12)]))),
            ]  # fmt: skip
    broken = []
    for at, body in rows * 30:
        raw = bytearray(body)
        for _ in range(chance.randint(0, 6)):
            raw[chance.randrange(12, len(raw))] = chance.randrange(256)
        broken.append(
            (at, bytes(raw[: chance.randint(0, len(raw))] if chance.random() < 0.3 else raw))
        )
    data = read(capture(broken))
    assert data["packets"] == len(broken)
    packets.judge(data)


# ---- Passwords


@pytest.mark.parametrize(
    ("port", "words", "how"),
    [
        (
            80,
            [b"GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic c2VjcmV0\r\n\r\n"],
            "HTTP",
        ),
        (
            8080,
            [b"POST /in HTTP/1.1\r\nHost: a.example\r\n\r\n", b"user=a&password=s3cret"],
            "HTTP",
        ),
        (21, [b"USER bob\r\n", b"PASS s3cret\r\n"], "FTP"),
        (110, [b"USER bob\r\n", b"PASS s3cret\r\n"], "POP3"),
        (143, [b"a1 LOGIN bob s3cret\r\n"], "IMAP"),
        (25, [b"EHLO x\r\n", b"AUTH PLAIN c2VjcmV0\r\n"], "SMTP"),
        (1883, [b"\x10\x16\0\4MQTT\4\xc2\0\x3c\0\1a\0\1b\0\6s3cret"], "MQTT"),
    ],
)
def test_an_open_password_is_noticed_and_never_kept(capture, port, words, how):
    data = read(capture(talk(TV, port, *words)))
    assert [r["how"] for r in data["logins"]] == [how]
    findings, _checks = packets.judge(data)
    found = next(f for f in findings if f.rule == "recon.packets.password_clear")
    assert found.severity == "medium"  # Inside the network. Across the internet is worse.
    for text in (json.dumps(data), str(findings)):
        assert "s3cret" not in text and "c2VjcmV0" not in text and "bob" not in text


def test_an_open_password_across_the_internet_is_urgent(judged):
    found = judged(talk(WEB, 21, b"USER bob\r\n", b"PASS s3cret\r\n"))["password_clear"]
    assert found.severity == "high" and "internet" in found.detail


@pytest.mark.parametrize(
    ("port", "words"),
    [
        (80, [b"GET /password=1 HTTP/1.1\r\nHost: a.example\r\n\r\n"]),
        (21, [b"USER anonymous\r\n"]),
        (1883, [b"\x10\x0d\0\4MQTT\4\2\0\x3c\0\1a"]),
        (25, [b"EHLO x\r\n", b"STARTTLS\r\n"]),
        (443, [b"\x16\x03\1PASS x"]),
    ],
)
def test_no_password_is_claimed_without_one(capture, port, words):
    assert read(capture(talk(WEB, port, *words)))["logins"] == []


def test_snmps_community_name_counts(judged):
    body = bytes.fromhex("302902010104067075626c6963a01c02040000000102010002010030")
    found = judged([(0, udp(PC, 5000, TV, 161, body))])["password_clear"]
    assert "SNMP" in found.title and "public" not in found.detail


# ---- Names and encryption


def hello(name: str, version: int | None = None) -> bytes:
    """A TLS hello from a client, or from a server if it names the version it chose."""
    if version is None:
        entry = b"\0" + struct.pack("!H", len(name)) + name.encode()
        ext = struct.pack("!HHH", 0, len(entry) + 2, len(entry)) + entry
        ext = struct.pack("!HH", 0xFF, 1500) + bytes(1500) + ext  # Like today's large hellos.
        body = (
            b"\3\3"
            + bytes(32)
            + b"\0"
            + b"\0\2\x13\1"
            + b"\1\0"
            + struct.pack("!H", len(ext))
            + ext
        )
        kind = 1
    else:
        ext = struct.pack("!HHH", 43, 2, version) if version == 0x0304 else b""
        chosen = min(version, 0x0303)
        body = (
            struct.pack("!H", chosen)
            + bytes(32)
            + b"\0\x13\1\0"
            + struct.pack("!H", len(ext))
            + ext
        )
        kind = 2
    message = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return b"\x16\3\1" + struct.pack("!H", len(message)) + message


def test_a_sites_name_is_read_from_a_hello_in_two_packets(capture):
    whole = hello("shop.example")
    rows = talk(WEB, 443, whole[:900], whole[900:], reply=hello("", 0x0304))
    data = read(capture(rows))
    assert data["tls"][0]["name"] == "shop.example" and data["tls"][0]["version"] == "TLS 1.3"
    assert data["contacts"][0]["name"] == "shop.example"


@pytest.mark.parametrize(("version", "old"), [(0x0301, True), (0x0303, False), (0x0304, False)])
def test_only_retired_encryption_is_mentioned(judged, version, old):
    found = judged(talk(WEB, 443, hello("a.example"), reply=hello("", version)))
    assert ("old_encryption" in found) is old


def dns_pair(name: str, address: str, at=0.0, wait=0.01, number=7, kind=1, code=0, server=ROUTER):
    asked = lan_wire._encode_name(name) + struct.pack("!HH", kind, 1)
    question = struct.pack("!HHHHHH", number, 0x100, 1, 0, 0, 0) + asked
    answer = struct.pack("!HHHHHH", number, 0x8180 | code, 1, 0 if code else 1, 0, 0) + asked
    if not code:
        answer += lan_wire._encode_name(name) + struct.pack("!HHIH", 1, 1, 60, 4) + ip(address)
    rows = [(at, udp(PC, 40000 + number % 20000, server, 53, question))]
    if wait is not None:
        rows.append((at + wait, udp(server, 53, PC, 40000 + number % 20000, answer)))
    return rows


def test_lookups_name_the_places_contacted(judged):
    found = judged([*dns_pair("news.example", WEB), *talk(WEB, 9999, b"xx", at=1)])
    assert "news.example" in found["device"].detail
    assert "lookups" not in found


def test_slow_and_failing_lookups_are_told_apart(judged):
    slow = [r for n in range(12) for r in dns_pair(f"a{n}.example", WEB, n, 0.3, n)]
    assert "slow, 300 ms" in judged(slow)["lookups"].title
    lost = [r for n in range(20) for r in dns_pair("a.example", WEB, n, None if n < 5 else 0.01, n)]
    assert "fails 25%" in judged(lost)["lookups"].title
    missing = [r for n in range(20) for r in dns_pair("no.example", "", n, 0.01, n, code=3)]
    assert "lookups" not in judged(missing)  # A name that doesn't exist is a good answer.


def test_data_hidden_in_lookups(judged):
    chance = random.Random(1)
    names = [
        "".join(chance.choices("abcdef0123456789", k=44)) + ".t.bad.example" for _ in range(40)
    ]
    rows = [r for n, name in enumerate(names) for r in dns_pair(name, WEB, n / 10, 0.01, n)]
    found = judged(rows)["hidden_in_lookups"]
    assert "bad.example" in found.title and found.confidence == "possible"
    plain = [r for n in range(40) for r in dns_pair(f"img{n}.cdn.example", WEB, n / 10, 0.01, n)]
    assert "hidden_in_lookups" not in judged(plain)


# ---- Who claims what


def test_two_machines_claiming_the_router(judged):
    internet = [(n, tcp(f"203.0.113.{n}", 443, PC, 5000, ACK, 1, b"xx")) for n in range(9)]
    real, fake = (arp(ROUTER, MACS[ROUTER], PC), arp(ROUTER, "02bad0000001", PC))
    rows = [*internet, *((n, fake if n % 2 else real) for n in range(8))]
    found = judged(rows)["address_claimed_twice"]
    assert found.severity == "high" and "router's address" in found.title
    once = judged([*internet, (1, real), (2, fake), (3, fake)])["address_claimed_twice"]
    assert once.severity == "low"
    assert "address_claimed_twice" not in judged([*internet, (1, real), (2, real)])


def test_a_flood_of_one_kind_is_summed_up(capture):
    rows = [(n / 9, arp(f"10.0.{n % 99}.7", f"02{n % 1001:010x}", PC)) for n in range(2000)]
    findings, _checks = packets.judge(read(capture(rows)))
    assert sum(f.rule.endswith("claimed_twice") for f in findings) == packets.MOST
    assert "91 more" in next(f for f in findings if f.rule.endswith(".more")).detail


def dhcp(server: str, offered=TV, kind=2, options=b"") -> bytes:
    body = bytes([2 if kind in (2, 5) else 1, 1, 6, 0]) + bytes(12) + ip(offered) + bytes(8)
    body += mac(TV) + bytes(202) + b"\x63\x82\x53\x63" + bytes([53, 1, kind])
    body += (b"\x36\4" + ip(server) if kind in (2, 5) else b"") + options + b"\xff"
    if kind in (2, 5):
        return udp(server, 67, offered, 68, body)
    return udp("0.0.0.0", 68, "255.255.255.255", 67, body)


def test_two_machines_handing_out_settings(judged):
    assert "two_dhcp" not in judged([(0, dhcp(ROUTER)), (1, dhcp(ROUTER))])
    found = judged([(0, dhcp(ROUTER)), (1, dhcp(PC))])["two_dhcp"]
    assert ROUTER in found.detail and PC in found.detail


def test_a_device_is_named_by_how_it_asked_for_its_address(capture):
    words = b"\x0c\x05Pixel\x3c\x0fandroid-dhcp-16\x32\4" + ip(TV)
    data = read(capture([(0, dhcp("", "0.0.0.0", 3, words)), (1, udp(TV, 5000, WEB, 443))]))
    device = network.devices({"range": "0.0.0.0/0", "hosts": data["hosts"]})[0]
    assert device["names"] == ["Pixel"] and device["kind"] == "phone"


# ---- Scans and faults


def test_trying_many_doors_is_a_scan(judged):
    rows = [(n / 50, tcp(TV, 40000 + n, PC, n + 1, SYN, 5)) for n in range(40)]
    assert "40 ports" in judged(rows)["door_knocking"].title
    assert "door_knocking" not in judged(rows[:10])


def test_a_browser_is_not_a_scanner(judged):
    rows = []
    for n in range(60):
        rows += talk(f"203.0.113.{n + 1}", 443, hello("a.example"), sport=41000 + n, at=n / 10)
    assert "door_knocking" not in judged(rows)


def stream(server: str, lost_every: int, count=400, at=0.0) -> list:
    rows, seq = talk(server, 9000, at=at), 901
    for n in range(count):
        body = b"d" * 100
        row = tcp(server, 9000, PC, 50000, ACK, seq, body)
        rows.append((at + 1 + n / 100, row))
        if lost_every and n % lost_every == 0:
            rows.append((at + 1 + n / 100 + 0.004, row))
        seq += 100
    return rows


def test_loss_says_where_it_happens(judged):
    assert "loss" not in judged(stream(WEB, 0))
    far = judged(stream(WEB, 10) + stream(TV, 0, at=10))["loss"]
    assert "your own network is clean" in far.detail
    near = judged(stream(WEB, 10) + stream(TV, 10, at=10))["loss"]
    assert "suspect the Wi-Fi" in near.detail


def test_sequence_numbers_may_wrap(capture):
    opened = tcp(WEB, 9000, PC, 50000, SYN | ACK, 0xFFFFFEFF)
    rows, seq = [(0, tcp(PC, 50000, WEB, 9000, SYN)), (0.1, opened)], 0xFFFFFF00
    for n in range(20):
        rows.append((1 + n, tcp(WEB, 9000, PC, 50000, ACK, seq, b"d" * 100)))
        seq = (seq + 100) & 0xFFFFFFFF
    contact = read(capture(rows))["contacts"][0]
    assert contact["resent"] == 0 and contact["data"] == 20


def test_places_that_never_answer(judged):
    silent = [(n, tcp(PC, 45000 + n, WEB, 8883, SYN, 1)) for n in range(4)]
    assert "no answer" in judged(silent)["no_answer"].detail
    refused = []
    for n in range(4):
        refused += [
            (n, tcp(PC, 45000 + n, TV, 99, SYN)),
            (n, tcp(TV, 99, PC, 45000 + n, RST | ACK)),
        ]
    assert "all refused" in judged(refused)["no_answer"].detail
    assert "no_answer" not in judged(talk(WEB, 443, b"xx"))


def test_contacts_on_a_timer(judged):
    def rows(times):
        return [
            r for n, at in enumerate(times) for r in talk(WEB, 443, b"xx", sport=42000 + n, at=at)
        ]

    assert "every 60 seconds" in judged(rows([n * 60 for n in range(10)]))["clockwork"].detail
    chance = random.Random(2)
    assert "clockwork" not in judged(rows(sorted(chance.uniform(0, 600) for _ in range(10))))


def test_slow_connections_are_mentioned(judged):
    def rows(wait):
        return [r for n in range(8) for r in talk(WEB, 443, sport=43000 + n, at=n, wait=wait)]

    assert judged(rows(0.02))["delays"].severity == "info"
    assert judged(rows(0.4))["delays"].severity == "low"


def test_hostile_names_are_cleaned(capture):
    words = b"\x0c\x10\x1b[2J[red]evil\x07\x07\x07\x32\4" + ip(TV)
    rows = [(0, dhcp("", "0.0.0.0", 3, words)), (1, udp(TV, 5000, WEB, 9000)),
            *talk(WEB, 80, b"GET / HTTP/1.1\r\nHost: \x1b[31mevil.example\r\n\r\n")]  # fmt: skip
    findings, _checks = packets.judge(read(capture(rows)))
    assert "\x1b" not in str([(f.title, f.detail, f.subject) for f in findings])


def test_a_public_ipv6_address_used_here_is_ours(capture):
    def six(source, target, hardware, to):
        head = struct.pack("!IHBB", 6 << 28, 9, 17, 64)
        pair = socket.inet_pton(socket.AF_INET6, source) + socket.inet_pton(socket.AF_INET6, target)
        body = struct.pack("!HHHH", 5000, 9000, 9, 0) + b"x"
        return bytes.fromhex(to + hardware) + b"\x86\xdd" + head + pair + body

    own = "2001:db8:1::5"
    rows = [(0, six(own, "2001:db8:9::1", MACS[PC], MACS[ROUTER]))]
    rows += [(1, six(f"2001:db8:9::{n}", own, MACS[ROUTER], MACS[PC])) for n in range(1, 5)]
    data = read(capture(rows))
    assert data["hosts"][own]["mac"] == lan_mac(PC)
    assert "2001:db8:9::1" not in data["hosts"]


def lan_mac(address: str) -> str:
    return mac(address).hex(":")


# ---- The command


def invoke(*words):
    return CliRunner().invoke(build_app(discover()), ["recon", "packets", *words])


def test_the_command_explains_a_file(capture, monkeypatch):
    monkeypatch.setattr(cli_packets, "owners", lambda data: {WEB: "Example Hosting"})
    path = str(capture(talk(WEB, 21, b"USER bob\r\n", b"PASS s3cret\r\n")))
    shown = invoke(path)
    assert shown.exit_code == 0 and "FTP" in shown.output and "s3cret" not in shown.output
    assert "Example Hosting" in " ".join(shown.output.split())
    report = json.loads(invoke(path, "--json").stdout)
    assert report["status"] == "partial"  # No lookups were in it, and that's said.
    assert report["command"]["name"] == "packets"
    assert report["errors"] == []
    assert "error:" not in invoke(path, "--format", "agent").stdout


def test_with_no_file_it_prints_how_to_record(monkeypatch):
    monkeypatch.setattr(network, "local", lambda: {"gateways": {"wlan0": ROUTER}})
    result = invoke()
    assert result.exit_code == 2 and "tcpdump -i wlan0" in result.output


def test_a_missing_or_empty_file_is_said(tmp_path, capture):
    assert "Couldn't open" in invoke(str(tmp_path / "no.pcap")).output
    assert "has no packets" in " ".join(invoke(str(capture(pcap([])))).output.split())


# ---- The picture


def drawn(data: dict) -> tuple[ET.Element, ET.Element]:
    page = talk_svg.html(data).replace("<!DOCTYPE html>", "")
    return ET.fromstring(talk_svg.svg(data)), ET.fromstring(page)


def test_the_picture_joins_devices_to_places_and_marks_what_was_open(capture):
    rows = [*dns_pair("img.news.example", WEB), *talk(WEB, 443, hello("www.news.example"), at=1)]
    rows += talk("203.0.113.9", 80, b"GET / HTTP/1.1\r\nHost: old.example\r\n\r\n", at=2)
    picture, page = drawn(read(capture(rows)))
    links = [e.get("class") for e in picture.iter() if e.tag.endswith("path")]
    assert sorted(links) == ["link", "link open"]
    words = [e.text for e in picture.iter() if e.tag.endswith("text")]
    assert "news.example" in words and "old.example" in words  # One service is one place.
    assert any("readable by anyone" in (e.text or "") for e in page.iter("li"))


def test_hostile_names_stay_text_in_the_picture(capture):
    evil = b'GET / HTTP/1.1\r\nHost: <script>alert(1)</script>."onload=x.example\r\n\r\n'
    picture, page = drawn(read(capture(talk(WEB, 80, evil))))
    for root in (picture, page):
        tags = {e.tag.rpartition("}")[2] for e in root.iter()}
        assert not tags & {"script", "a", "image", "foreignObject"}
        assert not [k for e in root.iter() for k in e.attrib if k.startswith("on")]


def test_a_crowded_picture_says_what_it_left_out(capture):
    rows = [(n / 99, udp(f"192.168.7.{n % 40 + 2}", 5000, f"203.0.113.{n % 90 + 1}", 9000, b"x"))
            for n in range(360)]  # fmt: skip
    picture, _page = drawn(read(capture(rows)))
    words = " ".join(e.text or "" for e in picture.iter() if e.tag.endswith("text"))
    assert "20 quieter devices" in words and "smaller places" in words


def test_an_empty_picture_is_still_a_picture():
    drawn({"hosts": {}, "contacts": []})


def test_the_command_saves_a_private_picture(capture, tmp_path):
    path, out = str(capture(talk(WEB, 443, hello("a.example")))), tmp_path / "talk.html"
    assert invoke(path, "--save", str(out)).exit_code == 0
    assert out.stat().st_mode & 0o777 == 0o600
    assert invoke(path, "--save", str(out)).exit_code != 0  # Never replaced unless forced.
    assert invoke(path, "--save", str(tmp_path / "talk.txt")).exit_code == 2
