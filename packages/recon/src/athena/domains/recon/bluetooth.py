"""What a Bluetooth device probably is, how near it is, and the owner's memory of past searches.

All pure functions: `tools/recon/bluetooth_scan.py` reads BlueZ, and `bluetooth_memory.py` reads
and writes the memory file. Nothing here touches the machine.

**Kinds** come from what a device sends about itself, strongest clue first: its Class of Device
(classic Bluetooth), its appearance (Bluetooth Low Energy), Apple's advert types, the 16-bit
service UUIDs companies register, and the company id in its manufacturer data. The tables are
small on purpose, and each value was checked against the Bluetooth SIG's assigned numbers
(`company_identifiers.yaml`, `member_uuids.yaml`, `appearance_values.yaml` and
`class_of_device.yaml`, at bitbucket.org/bluetooth-SIG/public). Apple's advert types aren't
assigned by the SIG: they come from public research into Apple's Continuity protocol, so those
kinds always say "probably".

**Signal** is the strongest RSSI heard, said roughly. Walls, bodies and phone cases change it a
lot, so it's "near", "in the room" or "farther away", never a distance.

**Memory** (`record`) is opt-in, off by default, and the owner's own: they asked for "Bluetooth
devices that have been nearby for more than one scan". It keeps what Athena can tell about each
device, never where the search happened. Phones change their address every 15 minutes or so, so
one phone can show as several devices. Devices are grouped by stable clues where possible, and a
group made from a name or an advert pattern is marked `possible`.
"""

import re
from dataclasses import dataclass

# Company ids in manufacturer data, from the SIG's company_identifiers.yaml.
COMPANIES = {
    0x0002: "Intel",
    0x0006: "Microsoft",
    0x000A: "Qualcomm",
    0x000F: "Broadcom",
    0x001D: "Qualcomm",
    0x004C: "Apple",
    0x0059: "Nordic Semiconductor",
    0x0067: "GN Hearing",
    0x006B: "Polar",
    0x0075: "Samsung",
    0x0078: "Nike",
    0x0087: "Garmin",
    0x0089: "GN Hearing",
    0x009E: "Bose",
    0x00C4: "LG Electronics",
    0x00CC: "Beats",
    0x00E0: "Google",
    0x0103: "Bang & Olufsen",
    0x012D: "Sony",
    0x0131: "Cypress Semiconductor",
    0x0157: "Huami (Amazfit)",
    0x0171: "Amazon",
    0x01DA: "Logitech",
    0x022B: "Tesla",
    0x027D: "Huawei",
    0x02B2: "Oura",
    0x02E5: "Espressif",
    0x02FF: "Silicon Labs",
    0x0304: "Oura",
    0x038F: "Xiaomi",
    0x03FF: "Withings",
    0x0494: "Sennheiser",
    0x0553: "Nintendo",
    0x055D: "Valve",
    0x058E: "Meta",
    0x05A7: "Sonos",
    0x060F: "Signify (Philips Hue)",
    0x0618: "Audio-Technica",
    0x067C: "Tile",
    0x072F: "OnePlus",
    0x079A: "Oppo",
    0x07A2: "Roku",
    0x0837: "vivo",
    0x0CCB: "Nothing",
}
# Companies that make phones. A device with one of these ids may be a phone, or one of their
# watches, earbuds or TVs.
PHONE_MAKERS = frozenset({0x004C, 0x00E0, 0x0075, 0x027D, 0x038F, 0x072F, 0x079A, 0x0837, 0x0CCB})

# 16-bit service UUIDs that member companies registered, from the SIG's member_uuids.yaml.
SERVICES = {
    0xFCB2: ("apple", "Apple"),
    0xFCF1: ("android", "Google"),
    0xFD44: ("apple", "Apple"),
    0xFD5A: ("samsung", "Samsung"),
    0xFD6F: ("phone", ""),  # exposure notifications, sent by iPhones and Android phones
    0xFDF0: ("android", "Google"),
    0xFE03: ("speaker", "Amazon"),
    0xFE07: ("speaker", "Sonos"),
    0xFE2C: ("fast_pair", "Google"),
    0xFE95: ("xiaomi", "Xiaomi"),
    0xFE9F: ("android", "Google"),
    0xFEAA: ("beacon", "Google"),
    0xFEED: ("tag", "Tile"),
    0xFEF3: ("android", "Google"),
}
# Standard GATT services that say what a device does.
STANDARD_SERVICES = {
    0x180D: "fitness",  # heart rate
    0x1812: "input",  # human interface device
    0x184E: "headphones",  # audio stream control (LE Audio)
    0x1850: "headphones",  # published audio capabilities (LE Audio)
}

# Apple's Continuity advert types (the first byte of each item in its manufacturer data).
APPLE_TYPES = {
    0x02: "beacon",
    0x07: "apple_headphones",
    0x09: "apple_tv",
    0x0C: "apple_device",
    0x0D: "iphone",  # offers its hotspot
    0x0E: "iphone",  # its hotspot is in use
    0x0F: "apple_device",
    0x10: "apple_device",
    0x12: "find_my",
}

# Kind codes, with how each is said. "Probably" is in the text, since all of this is a guess from
# what a device chose to send.
KINDS = {
    "phone": "probably a phone",
    "iphone": "probably an iPhone",
    "apple_device": "probably an iPhone or other Apple device",
    "apple_headphones": "probably AirPods or Beats headphones",
    "apple_tv": "probably an Apple TV or AirPlay speaker",
    "find_my": "an Apple Find My signal (an AirTag, or an Apple device away from its owner)",
    "apple": "probably an Apple device",
    "android": "probably an Android phone or Google device",
    "fast_pair": "probably headphones or a speaker, using Google Fast Pair",
    "samsung": "probably a Samsung phone, watch, earbuds or TV",
    "xiaomi": "probably a Xiaomi phone, band or home gadget",
    "windows": "probably a Windows computer",
    "computer": "probably a computer",
    "tablet": "probably a tablet",
    "watch": "probably a watch",
    "fitness": "probably a fitness tracker or sensor",
    "headphones": "probably headphones or a headset",
    "speaker": "probably a speaker",
    "car": "probably a car's audio system",
    "tv": "probably a TV or screen",
    "media": "probably a TV box or media player",
    "input": "probably a keyboard, mouse or controller",
    "gaming": "probably a game controller or console",
    "printer": "probably a printer or camera",
    "network": "probably a network device",
    "health": "probably a health device",
    "tag": "probably a tracker tag, like a Tile",
    "beacon": "probably a beacon",
    "light": "probably a smart light or home gadget",
    "glasses": "probably smart glasses",
    "unknown": "not sure what this is",
}
PHONE_LIKE = frozenset({"phone", "iphone", "apple_device", "android", "samsung"})

# Class of Device, from class_of_device.yaml: major class (bits 8 to 12), and for audio/video and
# computers, the minor class (bits 2 to 7).
_COD_MAJOR = {
    1: "computer",
    2: "phone",
    3: "network",
    4: "headphones",
    5: "input",
    6: "printer",
    7: "watch",
    8: "gaming",
    9: "health",
}
_COD_AUDIO = {
    1: "headphones",
    2: "headphones",
    5: "speaker",
    6: "headphones",
    7: "speaker",
    8: "car",
    9: "media",
    10: "speaker",
    14: "tv",
    15: "tv",
    18: "gaming",
    19: "headphones",  # hearing aid
    20: "glasses",
}
_COD_COMPUTER = {6: "watch", 7: "tablet"}
# Appearance categories (the value's top 10 bits), from appearance_values.yaml.
_APPEARANCE = {
    0x001: "phone",
    0x002: "computer",
    0x003: "watch",
    0x005: "tv",
    0x006: "input",
    0x007: "glasses",
    0x008: "tag",
    0x009: "tag",
    0x00A: "media",
    0x00D: "fitness",
    0x00F: "input",
    0x011: "fitness",
    0x012: "fitness",
    0x016: "light",
    0x01F: "light",
    0x021: "speaker",
    0x025: "headphones",
    0x027: "media",
    0x028: "tv",
    0x029: "headphones",
    0x02A: "gaming",
    0x031: "health",
    0x032: "health",
    0x034: "health",
    0x035: "health",
}
# BlueZ's own icon names, which it works out from the class or appearance. A last resort.
_ICONS = {
    "phone": "phone",
    "computer": "computer",
    "audio-headphones": "headphones",
    "audio-headset": "headphones",
    "audio-card": "speaker",
    "video-display": "tv",
    "multimedia-player": "media",
    "input-keyboard": "input",
    "input-mouse": "input",
    "input-gaming": "gaming",
    "input-tablet": "input",
    "printer": "printer",
    "camera-photo": "printer",
    "camera-video": "printer",
    "network-wireless": "network",
}
_UUID16 = re.compile(r"^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$")


@dataclass(frozen=True)
class Kind:
    code: str
    maker: str = ""

    @property
    def text(self) -> str:
        return KINDS.get(self.code, KINDS["unknown"])

    @property
    def phone_like(self) -> bool:
        return self.code in PHONE_LIKE


def uuid16(uuid: str) -> int | None:
    """A full 128-bit UUID's 16-bit short form, if it's one of the SIG's."""
    match = _UUID16.fullmatch(str(uuid).lower())
    return int(match.group(1), 16) if match else None


def apple_types(data: bytes) -> list[int]:
    """The item types in Apple's manufacturer data, read as type, length, value, and so on."""
    found, at = [], 0
    while at + 1 < len(data) and len(found) < 8:
        kind, length = data[at], data[at + 1]
        found.append(kind)
        at += 2 + length
    return found


def kind(
    device_class: int | None = None,
    appearance: int | None = None,
    uuids: tuple[str, ...] = (),
    companies: dict[int, bytes] | None = None,
    icon: str = "",
) -> Kind:
    """What a device probably is, from what it sent. Each argument may be missing."""
    companies = companies or {}
    maker = next((COMPANIES[cid] for cid in companies if cid in COMPANIES), "")
    if isinstance(device_class, int) and device_class > 0:
        major, minor = (device_class >> 8) & 0x1F, (device_class >> 2) & 0x3F
        code = _COD_MAJOR.get(major)
        if major == 4:
            code = _COD_AUDIO.get(minor, "headphones")
        elif major == 1:
            code = _COD_COMPUTER.get(minor, "computer")
        if code:
            return Kind(code, maker)
    if isinstance(appearance, int) and appearance > 0:
        code = _APPEARANCE.get(appearance >> 6)
        if code:
            return Kind(code, maker)
    if 0x004C in companies:
        types = apple_types(companies[0x004C])
        for wanted in ("iphone", "apple_headphones", "apple_tv", "find_my", "apple_device"):
            if any(APPLE_TYPES.get(t) == wanted for t in types):
                return Kind(wanted, "Apple")
        return Kind("apple", "Apple")
    shorts = [s for s in (uuid16(u) for u in uuids) if s is not None]
    for short in shorts:
        if short in SERVICES:
            code, company = SERVICES[short]
            return Kind(code, maker or company)
    for short in shorts:
        if short in STANDARD_SERVICES:
            return Kind(STANDARD_SERVICES[short], maker)
    if 0x0006 in companies:
        return Kind("windows", "Microsoft")
    if 0x0075 in companies:
        return Kind("samsung", "Samsung")
    if 0x00E0 in companies:
        return Kind("android", "Google")
    if 0x038F in companies:
        return Kind("xiaomi", "Xiaomi")
    if 0x067C in companies:
        return Kind("tag", "Tile")
    if any(cid in PHONE_MAKERS for cid in companies):
        return Kind("phone", maker)
    if icon in _ICONS:
        return Kind(_ICONS[icon], maker)
    return Kind("unknown", maker)


def nearness(rssi: int | None) -> str:
    """A rough word for a signal strength in dBm. Walls and bodies change it a lot."""
    if not isinstance(rssi, int) or isinstance(rssi, bool):
        return "unknown"
    if rssi >= -60:
        return "near"
    if rssi >= -78:
        return "room"
    return "far"


NEARNESS = {"near": "near", "room": "in the room", "far": "farther away", "unknown": "no signal"}
NEARNESS_HELP = (
    "near means within a few steps, in the room means close by, and farther away may be "
    "another room or outside. Walls, bodies and cases weaken a signal, so it's a rough guide."
)


def address_kind(address: str, address_type: str) -> str:
    """public, static (fixed random), private (changes every few minutes), or unknown.

    A random address's top two bits say which: 11 is static, 01 resolvable, 00 non-resolvable.
    """
    if address_type == "public":
        return "public"
    if address_type != "random" or not re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}", address):
        return "unknown"
    top = int(address[:2], 16) >> 6
    return "static" if top == 0b11 else "private"


def pattern(companies: dict[int, bytes]) -> str:
    """A rough fingerprint of a device's manufacturer data: company, advert type and length.

    Many devices share one (every iPhone sends the same kind of advert), so memory only uses it
    when exactly one device in a search has it, and marks the grouping `possible`.
    """
    for cid in sorted(companies):
        data = companies[cid]
        first = apple_types(data)[0] if cid == 0x004C and data else (data[0] if data else 0)
        return f"{cid:04x}:{first:02x}:{len(data)}"
    return ""


# ---- Memory. Pure: the file is read and written by tools/recon/bluetooth_memory.py.

MAX_DEVICES = 1000
MAX_ADDRESSES = 20
MAX_SEARCHES = 200
MAX_TEXT = 60
RECENT = 5


def empty() -> dict:
    return {"version": 1, "searches": [], "devices": []}


def record(memory: dict, sightings: list[dict], now: str) -> tuple[dict, list[dict]]:
    """Add one search to the memory. Returns the new memory and, for each sighting, its entry.

    Each sighting has `address`, `address_type`, `name`, `kind`, `maker`, `rssi` and `pattern`.
    Matching, strongest first: the same address; then, for a private address, the same name; then
    the same advert pattern, only if exactly one device in this search and one in memory have it.
    """
    memory = normalised(memory)
    number = (memory["searches"][-1]["number"] + 1) if memory["searches"] else 1
    memory["searches"].append({"number": number, "at": now, "heard": len(sightings)})
    memory["searches"] = memory["searches"][-MAX_SEARCHES:]
    devices = memory["devices"]
    by_address = {a["address"]: d for d in devices for a in d["addresses"]}
    patterns = [s.get("pattern") for s in sightings]
    used: set[int] = set()
    matched = []
    for sighting in sightings:
        address = str(sighting.get("address", ""))
        how = address_kind(address, str(sighting.get("address_type", "")))
        name = _text(sighting.get("name"))
        entry = by_address.get(address)
        grouped = "address"
        if entry is None and how == "private" and name:
            entry = _unused(
                devices, used, lambda d, name=name: d["name"] == name and d["how"] == "private"
            )
            grouped = "name"
        unique = sighting.get("pattern") and patterns.count(sighting.get("pattern")) == 1
        if entry is None and how == "private" and unique:
            same = [
                d for d in devices if d["pattern"] == sighting["pattern"] and d["how"] == "private"
            ]
            entry = same[0] if len(same) == 1 and id(same[0]) not in used else None
            grouped = "pattern"
        if entry is None:
            entry = {
                "id": _next_id(devices),
                "addresses": [],
                "how": how,
                "name": "",
                "label": "",
                "kind": "",
                "maker": "",
                "first_seen": now,
                "last_seen": now,
                "seen_in": [],
                "strongest": None,
                "pattern": "",
                "grouping": "certain" if how in ("public", "static") else "single",
            }
            devices.append(entry)
            grouped = "new"
        elif grouped in ("name", "pattern"):
            entry["grouping"] = "possible"
        used.add(id(entry))
        if address and address not in [a["address"] for a in entry["addresses"]]:
            entry["addresses"].append(
                {"address": address, "type": str(sighting.get("address_type", ""))[:10]}
            )
            entry["addresses"] = entry["addresses"][-MAX_ADDRESSES:]
            by_address[address] = entry
        entry["name"] = name or entry["name"]
        entry["kind"] = _text(sighting.get("kind")) or entry["kind"]
        entry["maker"] = _text(sighting.get("maker")) or entry["maker"]
        entry["pattern"] = _text(sighting.get("pattern")) or entry["pattern"]
        entry["last_seen"] = now
        if number not in entry["seen_in"]:
            entry["seen_in"] = (entry["seen_in"] + [number])[-MAX_SEARCHES:]
        rssi = sighting.get("rssi")
        if isinstance(rssi, int) and (entry["strongest"] is None or rssi > entry["strongest"]):
            entry["strongest"] = rssi
        matched.append(entry)
    if len(devices) > MAX_DEVICES:
        devices.sort(key=lambda d: d["last_seen"])
        memory["devices"] = devices[-MAX_DEVICES:]
    return memory, matched


def _unused(devices: list[dict], used: set[int], test) -> dict | None:
    return next((d for d in devices if id(d) not in used and test(d)), None)


def _next_id(devices: list[dict]) -> str:
    numbers = [int(d["id"][1:]) for d in devices if re.fullmatch(r"d[0-9]{1,6}", d["id"])]
    return f"d{max(numbers, default=0) + 1}"


def _text(value) -> str:
    return " ".join(str(value).split())[:MAX_TEXT] if isinstance(value, str) else ""


def normalised(memory) -> dict:
    """A memory read from a file, checked: anything odd is dropped, never trusted."""
    result = empty()
    if not isinstance(memory, dict):
        return result
    for item in memory.get("searches", []) if isinstance(memory.get("searches"), list) else []:
        if isinstance(item, dict) and _count(item.get("number")):
            result["searches"].append(
                {
                    "number": item["number"],
                    "at": _text(item.get("at")),
                    "heard": _count(item.get("heard")) or 0,
                }
            )
    result["searches"] = result["searches"][-MAX_SEARCHES:]
    for item in memory.get("devices", []) if isinstance(memory.get("devices"), list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            continue
        addresses = [
            {"address": _text(a.get("address")), "type": _text(a.get("type"))[:10]}
            for a in item.get("addresses", [])
            if isinstance(a, dict) and isinstance(a.get("address"), str)
        ][-MAX_ADDRESSES:]
        strongest = item.get("strongest")
        result["devices"].append(
            {
                "id": _text(item["id"])[:10],
                "addresses": addresses,
                "how": _text(item.get("how")) or "unknown",
                "name": _text(item.get("name")),
                "label": _text(item.get("label")),
                "kind": _text(item.get("kind")),
                "maker": _text(item.get("maker")),
                "first_seen": _text(item.get("first_seen")),
                "last_seen": _text(item.get("last_seen")),
                "seen_in": [n for n in item.get("seen_in", []) if _count(n)][-MAX_SEARCHES:]
                if isinstance(item.get("seen_in"), list)
                else [],
                "strongest": strongest
                if isinstance(strongest, int) and not isinstance(strongest, bool)
                else None,
                "pattern": _text(item.get("pattern")),
                "grouping": _text(item.get("grouping")) or "single",
            }
        )
    result["devices"] = result["devices"][-MAX_DEVICES:]
    return result


def _count(value) -> int | None:
    ok = isinstance(value, int) and not isinstance(value, bool) and 0 < value < 10**9
    return value if ok else None


def summary(memory: dict, matched: list[dict] | None = None) -> dict:
    """What the memory says about the latest search: new, again, missing, and repeat visitors.

    Each device becomes a plain dict that `radio.py` can show: its label or name, kind, how many
    of the last few searches it was in, and the counts the owner asked for.
    """
    memory = normalised(memory)
    numbers = [s["number"] for s in memory["searches"]]
    if not numbers:
        return {"searches": 0, "devices": []}
    latest = numbers[-1]
    recent = numbers[-RECENT:]
    devices = []
    for device in memory["devices"]:
        seen = device["seen_in"]
        devices.append(
            {
                "id": device["id"],
                "shown": device["label"] or device["name"],
                "labelled": bool(device["label"]),
                "kind": device["kind"] or "unknown",
                "maker": device["maker"],
                "how": device["how"],
                "grouping": device["grouping"],
                "searches": len(seen),
                "recent": sum(1 for n in seen if n in recent),
                "now": latest in seen,
                "new": seen == [latest],
                "first_seen": device["first_seen"],
                "last_seen": device["last_seen"],
                "strongest": device["strongest"],
                "signal": nearness(device["strongest"]),
            }
        )
    devices.sort(key=lambda d: (-d["now"], -d["searches"], len(d["id"]), d["id"]))
    return {
        "searches": len(numbers),
        "recent": len(recent),
        "devices": devices,
        "new": sum(1 for d in devices if d["new"]),
        "again": sum(1 for d in devices if d["now"] and not d["new"]),
        "missing": sum(1 for d in devices if not d["now"]),
        "more_than_once": sum(1 for d in devices if d["searches"] > 1),
    }


def find(memory: dict, wanted: str) -> dict | None:
    """A device in memory by its id (like d3) or any address it used, ignoring case."""
    wanted = wanted.strip().upper()
    for device in memory.get("devices", []):
        if device["id"].upper() == wanted:
            return device
        if any(a["address"].upper() == wanted for a in device["addresses"]):
            return device
    return None
