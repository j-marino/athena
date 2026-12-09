"""The packets network discovery sends, and reading the answers. Pure: bytes in, plain data out.

Nothing here opens a socket. `lan_scan.py` sends what's built here and passes back what came in.
Every answer is untrusted: another device on the network chose every byte. So each reader has
caps on sizes and counts, never follows a loop, and returns only short, cleaned text. A packet it
can't read gives nothing, never an exception that stops the scan.
"""

import html
import ipaddress
import re
import struct
import xml.etree.ElementTree as ElementTree

from athena.core.sanitize import sanitize, strip_ansi

try:  # A safer XML parser, if it's installed. Without it, `device_xml` refuses any DTD itself.
    from defusedxml import ElementTree as SafeElementTree  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - depends on what's installed
    SafeElementTree = None

MAX_PACKET = 9000
MAX_RECORDS = 200
MAX_XML = 64 * 1024
MAX_TEXT = 80
# The service types browsed, besides whatever `_services._dns-sd._udp` lists. Printers, AirPlay,
# Chromecast, HomeKit, Spotify Connect, Sonos, file sharing, SSH and web pages, plus a few that say
# clearly what a device is.
MDNS_TYPES = (
    "_ipp._tcp",
    "_ipps._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_googlecast._tcp",
    "_hap._tcp",
    "_spotify-connect._tcp",
    "_sonos._tcp",
    "_smb._tcp",
    "_afpovertcp._tcp",
    "_ssh._tcp",
    "_http._tcp",
    "_device-info._tcp",
    "_companion-link._tcp",
    "_hue._tcp",
    "_rtsp._tcp",
    "_esphomelib._tcp",
    "_matter._tcp",
    "_amzn-wplay._tcp",
)
SERVICES_LIST = "_services._dns-sd._udp.local"
# TXT keys that say what a device is. Everything else in a TXT record is dropped.
TXT_KEYS = frozenset(
    {"md", "model", "fn", "ty", "product", "usb_mfg", "usb_mdl", "mf", "am", "manufacturer", "rpmd"}
)
_A, _PTR, _TXT, _AAAA, _SRV = 1, 12, 16, 28, 33
_DEVICE_FIELDS = {
    "deviceType": "device_type",
    "friendlyName": "friendly_name",
    "manufacturer": "manufacturer",
    "modelName": "model",
    "modelNumber": "model_number",
    "modelDescription": "description",
}


class BadPacket(ValueError):
    """A packet that doesn't parse. Callers drop it."""


def clean(value: object, cap: int = MAX_TEXT) -> str:
    """Untrusted text, made plain: no escapes or control characters, one line, cut short."""
    if not isinstance(value, str):
        return ""
    return " ".join(sanitize(strip_ansi(value)).split())[:cap]


# ---- ICMP echo


def echo_request(sequence: int, version: int = 4) -> bytes:
    """An ICMP echo request. For ping sockets the kernel sets the identifier itself."""
    kind = 8 if version == 4 else 128
    payload = b"athena-network"
    header = struct.pack("!BBHHH", kind, 0, 0, 0, sequence & 0xFFFF)
    if version == 6:
        return header + payload  # The kernel fills IPv6's checksum, which needs the addresses.
    checksum = _checksum(header + payload)
    return struct.pack("!BBHHH", kind, 0, checksum, 0, sequence & 0xFFFF) + payload


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def is_echo_reply(data: bytes, version: int = 4) -> bool:
    return len(data) >= 8 and data[0] == (0 if version == 4 else 129)


# ---- DNS, for mDNS


def dns_query(questions: list[tuple[str, int]]) -> bytes:
    """A DNS query with these (name, type) questions, as a one-shot mDNS query sends it."""
    header = struct.pack("!HHHHHH", 0, 0, len(questions), 0, 0, 0)
    body = b"".join(_encode_name(name) + struct.pack("!HH", kind, 1) for name, kind in questions)
    return header + body


def mdns_queries() -> list[bytes]:
    """What a scan sends to 224.0.0.251: which services exist, then the common ones by name."""
    return [
        dns_query([(SERVICES_LIST, _PTR)]),
        dns_query([(f"{kind}.local", _PTR) for kind in MDNS_TYPES[:11]]),
        dns_query([(f"{kind}.local", _PTR) for kind in MDNS_TYPES[11:]]),
    ]


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("utf-8")
        if not 0 < len(raw) < 64:
            raise ValueError(f"bad DNS label in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    """A possibly compressed name. Pointers are followed at most 20 times, so a loop ends."""
    labels: list[str] = []
    position, after, jumps, total = offset, None, 0, 0
    while True:
        if position >= len(data):
            raise BadPacket("name runs past the end")
        length = data[position]
        if length == 0:
            position += 1
            break
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                raise BadPacket("pointer runs past the end")
            if after is None:
                after = position + 2
            jumps += 1
            position = ((length & 0x3F) << 8) | data[position + 1]
            if jumps > 20 or position >= len(data):
                raise BadPacket("too many pointers")
            continue
        if length & 0xC0:
            raise BadPacket("unknown label type")
        label = data[position + 1 : position + 1 + length]
        if len(label) < length:
            raise BadPacket("label runs past the end")
        total += length + 1
        if total > 255:
            raise BadPacket("name too long")
        labels.append(label.decode("utf-8", errors="replace"))
        position += 1 + length
    return ".".join(labels), after if after is not None else position


def dns_records(data: bytes) -> list[dict]:
    """The records in a DNS answer: name, type and data. A query, or junk, gives nothing."""
    try:
        return _records(data[:MAX_PACKET])
    except (BadPacket, struct.error, ValueError):
        return []


def _records(data: bytes) -> list[dict]:
    if len(data) < 12:
        return []
    _id, flags, questions, answers, authority, extra = struct.unpack("!HHHHHH", data[:12])
    if not flags & 0x8000:
        return []  # Someone else's question, not an answer.
    position = 12
    for _ in range(min(questions, 50)):
        _name, position = _read_name(data, position)
        position += 4
    found = []
    for _ in range(min(answers + authority + extra, MAX_RECORDS)):
        name, position = _read_name(data, position)
        if position + 10 > len(data):
            break
        kind, _class, _ttl, length = struct.unpack("!HHIH", data[position : position + 10])
        start, position = position + 10, position + 10 + length
        if position > len(data):
            break
        record = _record(data, name, kind, start, length)
        if record:
            found.append(record)
    return found


def _record(data: bytes, name: str, kind: int, start: int, length: int) -> dict | None:
    rdata = data[start : start + length]
    if kind == _A and length == 4:
        return {"name": name, "type": "A", "data": str(ipaddress.IPv4Address(rdata))}
    if kind == _AAAA and length == 16:
        return {"name": name, "type": "AAAA", "data": str(ipaddress.IPv6Address(rdata))}
    if kind == _PTR:
        return {"name": name, "type": "PTR", "data": _read_name(data, start)[0]}
    if kind == _SRV and length >= 7:
        port = struct.unpack("!H", rdata[4:6])[0]
        return {"name": name, "type": "SRV", "data": _read_name(data, start + 6)[0], "port": port}
    if kind == _TXT:
        strings, position = [], 0
        while position < len(rdata) and len(strings) < 40:
            size = rdata[position]
            strings.append(rdata[position + 1 : position + 1 + size].decode("utf-8", "replace"))
            position += 1 + size
        return {"name": name, "type": "TXT", "data": strings}
    return None


def mdns_info(records: list[dict]) -> dict:
    """What one device's mDNS answer says about it: names, services and a few TXT keys."""
    names: list[str] = []
    hosts: list[str] = []
    services: dict[str, dict] = {}
    txt: dict[str, str] = {}
    types: list[str] = []
    for record in records:
        name = record["name"].casefold().rstrip(".")
        if record["type"] == "PTR" and name == SERVICES_LIST:
            kind = _service_type(record["data"])
            if kind and kind not in types:
                types.append(kind)
        elif record["type"] == "PTR" and _service_type(name):
            kind = _service_type(name)
            instance = _instance(record["data"], kind)
            services.setdefault(kind, {"type": kind, "instance": instance, "port": None})
        elif record["type"] == "SRV":
            kind = _service_type(name)
            if kind:
                entry = services.setdefault(
                    kind, {"type": kind, "instance": _instance(name, kind), "port": None}
                )
                entry["port"] = record["port"]
            _add(hosts, _host(record["data"]))
        elif record["type"] in ("A", "AAAA"):
            _add(hosts, _host(name))
        elif record["type"] == "TXT":
            for item in record["data"]:
                key, _, value = item.partition("=")
                if key.casefold() in TXT_KEYS and value and len(txt) < 12:
                    txt.setdefault(key.casefold(), clean(value, 60))
    # A service's instance name, like "Office printer", reads better than a host name.
    for entry in services.values():
        _add(names, entry["instance"])
    return {
        "names": names[:6],
        "hosts": hosts[:4],
        "services": sorted(services.values(), key=lambda s: s["type"])[:30],
        "types": types[:40],
        "txt": txt,
    }


def _add(names: list[str], name: str) -> None:
    if name and name not in names:
        names.append(name)


_SERVICE = re.compile(r"(_[a-z0-9-]{1,30}\._(tcp|udp))\.local")


def _service_type(name: str) -> str:
    match = _SERVICE.search(name.casefold())
    return match[1] if match and not match[1].startswith("_services") else ""


def _instance(name: str, kind: str) -> str:
    suffix = f".{kind}.local"
    if name.casefold().endswith(suffix):
        return clean(name[: -len(suffix)], 60)
    return ""


def _host(name: str) -> str:
    return clean(name.rstrip(".").removesuffix(".local"), 60)


# ---- SSDP


def msearch(target: str = "ssdp:all", wait: int = 2) -> bytes:
    """The SSDP search UPnP devices answer. It asks only "who's there"."""
    return (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        f"MX: {wait}\r\n"
        f"ST: {target}\r\n"
        "USER-AGENT: athena\r\n\r\n"
    ).encode("ascii")


def ssdp_headers(data: bytes) -> dict:
    """The few headers kept from an SSDP answer: where its description is, and what it is."""
    text = data[:MAX_PACKET].decode("utf-8", errors="replace")
    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
    if not lines or not lines[0].upper().startswith("HTTP/1.1 200"):
        return {}
    kept: dict[str, str] = {}
    for line in lines[1:60]:
        key, sep, value = line.partition(":")
        key = key.strip().casefold()
        if sep and key in ("location", "server", "st", "usn") and key not in kept:
            kept[key] = clean(value.strip(), 300)
    return kept


def device_xml(body: bytes) -> dict:
    """A UPnP description's name, maker and model. Refuses DTDs, so no entity is ever expanded."""
    if len(body) > MAX_XML:
        return {"error": "too_big"}
    lowered = body.lower()
    if b"\0" in body or b"<!doctype" in lowered or b"<!entity" in lowered:
        # A NUL means UTF-16 or UTF-32, which could hide a DTD from the check above.
        return {"error": "refused"}
    # Other control characters aren't allowed in XML, and some devices send them anyway.
    body = re.sub(rb"[\x01-\x08\x0b\x0c\x0e-\x1f]", b"", body)
    try:
        parser = SafeElementTree or ElementTree
        root = parser.fromstring(body)
    except Exception:  # noqa: BLE001 - any parse failure, from either parser, means no answer
        return {"error": "unreadable"}
    device = next((el for el in root.iter() if _tag(el) == "device"), None)
    if device is None:
        return {"error": "no_device"}
    found: dict = {}
    for child in device:
        field = _DEVICE_FIELDS.get(_tag(child))
        if field:
            found[field] = clean(child.text or "", 120)
    services = [clean(el.text or "", 120) for el in root.iter() if _tag(el) == "serviceType"]
    types = [clean(el.text or "", 120) for el in root.iter() if _tag(el) == "deviceType"]
    found["services"] = [s for s in services if s][:30]
    found["device_types"] = [t for t in types if t][:10]
    found["igd"] = any("InternetGatewayDevice" in t for t in types) or any(
        "WANIPConnection" in s or "WANPPPConnection" in s for s in services
    )
    return found


def _tag(element) -> str:
    tag = element.tag if isinstance(element.tag, str) else ""
    return tag.rsplit("}", 1)[-1]


# ---- NetBIOS


def netbios_status_request(transaction: int = 0x4154) -> bytes:
    """A NetBIOS node status query for "*", which Windows and Samba answer with their names."""
    name = b"*" + b"\0" * 15
    encoded = b"".join(bytes([65 + (b >> 4), 65 + (b & 0x0F)]) for b in name)
    header = struct.pack("!HHHHHH", transaction, 0, 1, 0, 0, 0)
    return header + b"\x20" + encoded + b"\0" + struct.pack("!HH", 0x21, 1)


def netbios_name(data: bytes) -> str:
    """The machine's own name from a node status answer, or nothing."""
    try:
        if len(data) < 57:
            return ""
        position = 12 + 34 + 10  # Header, the encoded name, then type, class, TTL and length.
        count = data[position]
        position += 1
        for index in range(min(count, 30)):
            entry = data[position + index * 18 : position + index * 18 + 18]
            if len(entry) < 18:
                break
            suffix, flags = entry[15], struct.unpack("!H", entry[16:18])[0]
            if suffix == 0 and not flags & 0x8000:
                name = entry[:15].decode("ascii", errors="replace").strip()
                return clean(re.sub(r"[^A-Za-z0-9._ -]", "", name), 15)
    except (IndexError, struct.error):
        return ""
    return ""


# ---- HTTP


_TITLE = re.compile(rb"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)


def html_title(body: bytes) -> str:
    match = _TITLE.search(body[:MAX_XML])
    if not match:
        return ""
    return clean(html.unescape(match[1].decode("utf-8", errors="replace")))
