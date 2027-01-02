"""Smart devices' own formats: who to ask, what's asked, and reading the answers. Pure.

Nothing here opens a socket. Every question only asks a device what it is: none switches, sets or
logs in to anything. Each answer is untrusted, capped, and read for a few named fields. Everything
else in it is dropped, which for some devices includes the Wi-Fi name and their exact position.
"""

import json
import re
import struct

from athena.tools.recon import lan_wire

MAX_JSON = 64 * 1024
KASA_PORT, WIZ_PORT = 9999, 38899
WIZ_QUESTION = b'{"method":"getSystemConfig","params":{}}'
COIOT = ("224.0.1.187", 5683)  # CoAP's "all devices" group, where older Shelly devices announce.
TUYA_PORTS = (6666, 6667)
# Programs that announce themselves on a port of their own. Their messages aren't read.
PROGRAM_PORTS = {17500: "Dropbox", 57621: "Spotify", 27036: "Steam"}


def _object(body: bytes) -> dict:
    if len(body) > MAX_JSON:
        return {}
    try:
        found = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def _said(name: object = "", model: object = "", firmware: object = "", **more) -> dict:
    """What a device said it is. Every reader here is for one kind, a smart device unless named."""
    values = {"name": name, "model": model, "firmware": firmware}
    more.setdefault("kind", "smart_home")
    kept = {key: lan_wire.clean(value, 60) for key, value in values.items()}
    return {**{key: value for key, value in kept.items() if value}, **more}


# ---- Web answers. Each reader returns {} for anything that isn't the device it expects.


def shelly(body: bytes) -> dict:
    """/shelly, which Shelly devices answer even when a password is set."""
    data = _object(body)
    locked = data.get("auth_en", data.get("auth"))
    if not isinstance(locked, bool) or not (data.get("type") or data.get("app")):
        return {}
    return _said(
        data.get("name"),
        f"Shelly {data.get('app') or data.get('type')}",
        data.get("ver") or data.get("fw"),
        locked=locked,
        why_open="" if locked else "it says no password is set",
    )


def wled(body: bytes) -> dict:
    data = _object(body)
    if "leds" not in data or not data.get("ver"):
        return {}
    return _said(
        data.get("name"), "WLED", data.get("ver"), locked=False, why_open="WLED has no login"
    )


def hue(body: bytes) -> dict:
    data = _object(body)
    if not data.get("modelid") or not data.get("swversion"):
        return {}
    return _said(data.get("name"), f"Hue bridge {data['modelid']}", data.get("swversion"))


def cast(body: bytes) -> dict:
    data = _object(body)
    device = data.get("device_info") if isinstance(data.get("device_info"), dict) else {}
    firmware = data.get("cast_build_revision") or data.get("build_version")
    if not firmware:
        return {}
    return _said(data.get("name"), device.get("model_name"), firmware, kind="")  # TV or speaker.


def samsung(body: bytes) -> dict:
    device = _object(body).get("device")
    if not isinstance(device, dict) or not device.get("modelName"):
        return {}
    return _said(
        device.get("name"), device.get("modelName"), device.get("firmwareVersion"), kind="tv"
    )


def roku(body: bytes) -> dict:
    root, _error = lan_wire._root(body)
    if root is None or lan_wire._tag(root) != "device-info":
        return {}
    found = {lan_wire._tag(child): child.text or "" for child in root}
    return _said(
        found.get("user-device-name") or found.get("friendly-device-name"),
        f"Roku {found.get('model-name', '')}".strip(),
        found.get("software-version"),
        kind="tv",
    )


_ESP = re.compile(r"espressif|allterco|shelly", re.IGNORECASE)


def questions(host: dict) -> list[tuple[int, str, object]]:
    """Which web address tells what this device is: (port, path, reader). Few or none for most.

    A device is only asked what its own hints point to, so a laptop is never asked if it's a bulb.
    """
    ports = set(host.get("ports") or ())
    mdns = host.get("mdns") or {}
    offers = {service["type"] for service in mdns.get("services", [])}
    names = " ".join([*mdns.get("names", []), *mdns.get("hosts", [])])
    maker = str(host.get("maker", ""))
    found = []
    if 80 in ports and ("_shelly._tcp" in offers or _ESP.search(f"{maker} {names}")):
        found.append((80, "/shelly", shelly))
    if 80 in ports and "_wled._tcp" in offers:
        found.append((80, "/json/info", wled))
    if 80 in ports and ("_hue._tcp" in offers or re.search("signify|philips", maker, re.I)):
        found.append((80, "/api/config", hue))
    if 8008 in ports:
        found.append((8008, "/setup/eureka_info", cast))
    if 8060 in ports:
        found.append((8060, "/query/device-info", roku))
    if 8001 in ports:
        found.append((8001, "/api/v2/", samsung))
    return found


# ---- UDP answers


def kasa_question() -> bytes:
    """TP-Link Kasa's "what are you", hidden the way its app hides it. It changes nothing."""
    return _kasa_hide(b'{"system":{"get_sysinfo":{}}}')


def _kasa_hide(plain: bytes) -> bytes:
    key, out = 171, bytearray()
    for byte in plain:
        key ^= byte
        out.append(key)
    return bytes(out)


def _kasa_show(hidden: bytes) -> bytes:
    key, out = 171, bytearray()
    for byte in hidden:
        out.append(key ^ byte)
        key = byte
    return bytes(out)


def kasa(packet: bytes) -> dict:
    """Model, firmware and name. Its position, which it also sends, is dropped."""
    system = _object(_kasa_show(packet[: lan_wire.MAX_PACKET])).get("system")
    info = system.get("get_sysinfo") if isinstance(system, dict) else None
    if not isinstance(info, dict) or not info.get("model"):
        return {}
    return _said(
        info.get("alias"),
        f"Kasa {info['model']}",
        info.get("sw_ver"),
        locked=False,
        why_open="its local control answers anyone",
    )


def wiz(packet: bytes) -> dict:
    result = _object(packet).get("result")
    if not isinstance(result, dict) or not result.get("moduleName"):
        return {}
    return _said(
        "",
        f"WiZ {result['moduleName']}",
        result.get("fwVersion"),
        locked=False,
        why_open="its local control answers anyone",
    )


def wants_kasa(host: dict) -> bool:
    return 9999 in (host.get("ports") or ()) or "tp-link" in str(host.get("maker", "")).casefold()


def wants_wiz(host: dict) -> bool:
    return str(host.get("maker", "")).casefold().startswith("wiz")


# ---- What a service says first, before anything is asked

BANNER_PORTS = (21, 22, 23)


def banner(data: bytes) -> str:
    """The first line a server sends by itself, like SSH's version. Telnet's control bytes go."""
    plain = re.sub(rb"\xff[\xfb-\xfe].|\xff.", b"", data[:512], flags=re.DOTALL)
    lines = [lan_wire.clean(line, 80) for line in plain.decode("utf-8", "replace").splitlines()]
    return next((line for line in lines if line), "")


# ---- Announcements nobody asked for


def notify(packet: bytes) -> dict:
    """A UPnP device saying it's here (SSDP NOTIFY). Its description's address isn't followed."""
    text = packet[: lan_wire.MAX_PACKET].decode("utf-8", "replace")
    lines = text.splitlines()
    if not lines or not lines[0].upper().startswith("NOTIFY "):
        return {}
    kept: dict[str, str] = {}
    for line in lines[1:60]:
        key, colon, value = line.partition(":")
        key = key.strip().casefold()
        if colon and key in ("nt", "nts", "server") and key not in kept:
            kept[key] = lan_wire.clean(value.strip(), 200)
    return {} if kept.get("nts") == "ssdp:byebye" else kept


def coiot(packet: bytes) -> dict:
    """An older Shelly's status message: its model, from CoAP option 3332 ("SHSW-1#id#2")."""
    if len(packet) < 4 or packet[0] >> 6 != 1:
        return {}
    at, number = 4 + (packet[0] & 0x0F), 0
    for _ in range(20):
        if at >= len(packet) or packet[at] == 0xFF:
            break
        delta, length = packet[at] >> 4, packet[at] & 0x0F
        at += 1
        sizes = []
        for value in (delta, length):
            if value == 13 and at < len(packet):
                value, at = packet[at] + 13, at + 1
            elif value == 14 and at + 1 < len(packet):
                value, at = struct.unpack("!H", packet[at : at + 2])[0] + 269, at + 2
            elif value >= 13:
                return {}
            sizes.append(value)
        number += sizes[0]
        body, at = packet[at : at + sizes[1]], at + sizes[1]
        if number == 3332:
            model = body.decode("utf-8", "replace").partition("#")[0]
            return _said("", f"Shelly {model}") if re.fullmatch(r"[A-Z0-9-]{3,20}", model) else {}
    return {}


def tuya(packet: bytes) -> dict:
    """Whether this is a Tuya device announcing itself. What it says is encrypted, or an id."""
    marks = (b"\x00\x00\x55\xaa", b"\x00\x00\x66\x99")
    return _said("", "Tuya smart device") if packet.startswith(marks) else {}
