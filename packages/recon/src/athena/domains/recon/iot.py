"""What smart devices say they are, and what that means for the person who owns them. Pure.

HomeKit and Matter devices announce their exact kind, and whether anyone has set them up yet.
Others say their model and firmware. The numbers are from Apple's HomeKit Accessory Protocol
(accessory categories and the "sf" flag) and the Matter specification (device types and "CM").
"""

import re
from collections.abc import Callable

from athena.contract import Action, Finding
from athena.domains.recon import section

# HomeKit's accessory category, the "ci" in _hap._tcp: (what it is, Athena's kind).
HOMEKIT = {
    2: ("smart home hub", "smart_home"),
    3: ("smart fan", "smart_home"),
    4: ("garage door opener", "smart_home"),
    5: ("smart light", "smart_home"),
    6: ("smart lock", "smart_home"),
    7: ("smart plug", "smart_home"),
    8: ("smart switch", "smart_home"),
    9: ("smart thermostat", "smart_home"),
    10: ("smart sensor", "smart_home"),
    11: ("alarm system", "smart_home"),
    12: ("smart door", "smart_home"),
    13: ("smart window", "smart_home"),
    14: ("smart blind", "smart_home"),
    15: ("smart button", "smart_home"),
    17: ("camera", "camera"),
    18: ("video doorbell", "camera"),
    19: ("air purifier", "smart_home"),
    20: ("smart heater", "smart_home"),
    21: ("air conditioner", "smart_home"),
    22: ("humidifier", "smart_home"),
    23: ("dehumidifier", "smart_home"),
    24: ("Apple TV", "tv"),
    25: ("HomePod", "speaker"),
    26: ("smart speaker", "speaker"),
    28: ("sprinkler", "smart_home"),
    29: ("smart tap", "smart_home"),
    30: ("smart shower", "smart_home"),
    31: ("smart TV", "tv"),
    33: ("Wi-Fi router", "router"),
}
# Matter's device type, the "DT" in _matterc._udp.
MATTER = {
    0x000A: ("smart lock", "smart_home"),
    0x000E: ("smart home hub", "smart_home"),
    0x0015: ("door or window sensor", "smart_home"),
    0x0022: ("smart speaker", "speaker"),
    0x0023: ("video player", "tv"),
    0x0028: ("smart TV or streamer", "tv"),
    0x002B: ("smart fan", "smart_home"),
    0x0070: ("fridge", "smart_home"),
    0x0073: ("washing machine", "smart_home"),
    0x0074: ("robot vacuum", "smart_home"),
    0x0075: ("dishwasher", "smart_home"),
    0x0076: ("smoke or CO alarm", "smart_home"),
    0x0100: ("smart light", "smart_home"),
    0x0101: ("smart light", "smart_home"),
    0x0107: ("motion sensor", "smart_home"),
    0x010A: ("smart plug", "smart_home"),
    0x010B: ("smart plug", "smart_home"),
    0x010C: ("smart light", "smart_home"),
    0x010D: ("smart light", "smart_home"),
    0x0202: ("smart blind", "smart_home"),
    0x0301: ("smart thermostat", "smart_home"),
    0x0302: ("temperature sensor", "smart_home"),
}
# What guards a door, a picture or an alarm. Anyone else using one matters more than with a light.
_GUARDS = re.compile(r"lock|garage|door opener|alarm|camera|doorbell|smart door")
# Checked only by a deep scan. Ports that say what a device is, and ports that are a risk.
DEEP_PORTS = (
    21, 1400, 2375, 3389, 5555, 5900, 6379, 6668, 8001, 8008, 8060, 8123, 8291, 8883, 9200, 9999,
    27017, 32400, 34567, 37777,
)  # fmt: skip
# Port: (kind, weight), for network.classify.
DEEP_PORT_KINDS = (
    ((6668,), "smart_home", 3),
    ((8123,), "smart_home", 2),
    ((8060,), "tv", 3),
    ((1400,), "speaker", 3),
    ((34567,), "camera", 3),
    ((37777,), "camera", 3),
    ((5555,), "tv", 1),
)
# Port: (what usually uses it, severity, what that means, what to do).
RISKY = {
    5555: (
        "Android debugging (ADB)",
        "high",
        "it lets another device install apps and run commands, often after one tap on the screen "
        "and sometimes after none. Worms look for it on TVs and boxes.",
        "on the device, open Settings, then Developer options, and turn off USB and network "
        "debugging.",
    ),
    2375: (
        "Docker without a password",
        "high",
        "anyone who reaches it can start a container as root, which is full control of that "
        "machine.",
        "stop Docker listening on the network, or set up TLS on 2376.",
    ),
    6379: (
        "a Redis database",
        "medium",
        "it often has no password, so anything on the network could read or change it.",
        "make it listen on 127.0.0.1 only, or set a password.",
    ),
    9200: (
        "an Elasticsearch database",
        "medium",
        "it often has no password, so anything on the network could read or change it.",
        "make it listen on 127.0.0.1 only, or turn its security on.",
    ),
    27017: (
        "a MongoDB database",
        "medium",
        "it often has no password, so anything on the network could read or change it.",
        "make it listen on 127.0.0.1 only, or turn its login on.",
    ),
    34567: (
        "a video recorder's own control port",
        "medium",
        "cheap recorders and cameras use it, many share the same old software, and botnets look "
        "for it.",
        "update its firmware, change its password, and keep it off the internet. If there are no "
        "updates, put it on a guest network.",
    ),
    37777: (
        "a Dahua camera or recorder's control port",
        "medium",
        "its older firmware let anyone log in without the password.",
        "update its firmware, change its password, and keep it off the internet.",
    ),
    8291: (
        "MikroTik's Winbox",
        "low",
        "it controls the router, and old versions gave away the password.",
        "update RouterOS, and allow Winbox only from your own computer.",
    ),
    3389: (
        "Windows Remote Desktop",
        "low",
        "anyone on the network can try passwords on it.",
        "turn Remote Desktop off if you don't use it.",
    ),
    5900: (
        "screen sharing (VNC)",
        "low",
        "anyone on the network can try passwords on it, and most versions don't encrypt.",
        "turn screen sharing off if you don't use it.",
    ),
    21: (
        "FTP",
        "low",
        "its password and files cross the network as plain text.",
        "turn FTP off, and use SFTP or the device's HTTPS page.",
    ),
}


def _number(value: object) -> int:
    """A number a device sent, as decimal or 0x text. -1 if it isn't one."""
    text = str(value or "").strip().casefold()
    if re.fullmatch(r"0x[0-9a-f]{1,8}", text):
        return int(text, 16)
    return int(text) if re.fullmatch(r"[0-9]{1,10}", text) else -1


def facts(raw: dict, clean: Callable[[object, int], str]) -> dict:
    """What a device's own words say: exact kind, model, firmware, set up or not, locked or not.

    `locked` is True or False only if the device said so, and None if nobody knows.
    """
    mdns = raw.get("mdns") if isinstance(raw.get("mdns"), dict) else {}
    said = mdns.get("iot") if isinstance(mdns.get("iot"), dict) else {}
    said = {k: v for k, v in said.items() if isinstance(v, dict)}
    told = raw.get("identity") if isinstance(raw.get("identity"), dict) else {}
    found = {"what": "", "kind": "", "waiting": "", "locked": None, "why_open": ""}
    hap, matter = said.get("_hap._tcp", {}), said.get("_matterc._udp", {})
    for table, value in ((MATTER, matter.get("dt")), (HOMEKIT, hap.get("ci"))):
        what, kind = table.get(_number(value), ("", ""))
        if what and not found["what"]:
            found["what"], found["kind"] = what, kind
    if not found["kind"] and told.get("kind") in ("smart_home", "tv"):
        found["kind"] = told["kind"]
    if _number(matter.get("cm")) in (1, 2):
        found["waiting"] = "Matter"
    elif hap and _number(hap.get("sf")) >= 0 and _number(hap.get("sf")) & 1:
        found["waiting"] = "HomeKit"
    if said.get("_home-assistant._tcp") and not found["what"]:
        found["what"], found["kind"] = "smart home hub", "smart_home"
    esp = said.get("_esphomelib._tcp", {})
    if esp:
        found["kind"] = found["kind"] or "smart_home"
        found["locked"] = bool(esp.get("api_encryption"))
        if not found["locked"]:
            found["why_open"] = "its ESPHome control port announces no encryption key"
    if isinstance(told.get("locked"), bool):
        found["locked"] = told["locked"]
        found["why_open"] = "" if told["locked"] else clean(told.get("why_open"), 80)
    firmware = (
        told.get("firmware")
        or next((v.get("ver") for k, v in said.items() if v.get("ver")), "")
        or next((v.get("version") for v in said.values() if v.get("version")), "")
    )
    shelly = said.get("_shelly._tcp", {})
    models = [told.get("model"), shelly.get("app"), esp.get("project_name"), esp.get("board")]
    found["firmware"] = clean(firmware, 60)
    found["models"] = [m for m in (clean(m, 60) for m in models) if m]
    found["name"] = clean(told.get("name"), 60)
    banners = raw.get("banners") if isinstance(raw.get("banners"), dict) else {}
    found["banners"] = {
        int(port): words
        for port, words in ((p, clean(b, 80)) for p, b in banners.items())
        if str(port).isdigit() and words
    }
    return found


# ---- What to look at


def findings(found: list[dict], called: Callable[[dict], str]) -> list[Finding]:
    """Findings about smart devices. `called` gives a device's name and address."""
    return [*_waiting(found, called), *_open(found, called), *_risky(found, called)]


def _some(devices: list[dict], called: Callable[[dict], str], extra: str = "") -> str:
    shown = [
        called(d) + (f", {d['what']}" if d["what"] else "") + (f": {d[extra]}" if extra else "")
        for d in devices[:10]
    ]
    more = len(devices) - len(shown)
    return "; ".join(shown) + (f"; and {more} more" if more > 0 else "")


def _ids(devices: list[dict]) -> str:
    return ",".join(d["mac"] or d["address"] for d in devices)


def _waiting(found: list[dict], called) -> list[Finding]:
    devices = [d for d in found if d["waiting"]]
    if not devices:
        return []
    guards = any(_GUARDS.search(d["what"]) for d in devices)
    one = len(devices) == 1
    return [
        section.finding(
            "recon.network.waiting",
            _ids(devices),
            "medium" if guards else "low",
            "likely",
            "The device announces this itself, over mDNS.",
            f"{len(devices)} smart {'device is' if one else 'devices are'} waiting to be set up",
            "\n".join(
                [
                    f"Saw: {_some(devices, called)}. "
                    f"{'It announces' if one else 'They announce'} that no one has added "
                    f"{'it' if one else 'them'} to {_systems(devices)} yet.",
                    "Means: whoever adds it first controls it that way. They need the code on "
                    "the device or its box, so this matters most if visitors can see that. It's "
                    "normal for a device you only use with its maker's own app.",
                    "Do: add it to your own home app, or turn HomeKit or Matter off in the "
                    "maker's app if it offers that.",
                ]
            ),
            external=True,
        )
    ]


def _systems(devices: list[dict]) -> str:
    return " or ".join(sorted({d["waiting"] for d in devices}))


def _open(found: list[dict], called) -> list[Finding]:
    devices = [d for d in found if d["locked"] is False]
    if not devices:
        return []
    guards = any(_GUARDS.search(d["what"]) for d in devices)
    one = len(devices) == 1
    return [
        section.finding(
            "recon.network.no_password",
            _ids(devices),
            "medium" if guards else "low",
            "likely",
            "Each device's own answer. Nothing was switched, and no password was tried.",
            f"{len(devices)} smart {'device' if one else 'devices'} can be controlled without a "
            "password",
            "\n".join(
                [
                    f"Saw: {_some(devices, called, 'why_open')}.",
                    "Means: anything on your Wi-Fi can switch it or change its settings: a "
                    "guest's phone, or another hacked gadget. Most cheap smart devices arrive "
                    "like this.",
                    "Do: set a password or encryption key in its settings if it has one. If "
                    "not, put it on a guest network.",
                ]
            ),
            external=True,
        )
    ]


def _risky(found: list[dict], called) -> list[Finding]:
    out = []
    for port, (what, severity, means, do) in RISKY.items():
        devices = [d for d in found if port in d["ports"]]
        if not devices:
            continue
        address = devices[0]["address"]
        out.append(
            section.finding(
                "recon.network.risky_port",
                f"{port} {_ids(devices)}",
                severity,
                "likely",
                "A connection was accepted. What uses the port is from its usual number.",
                f"{called(devices[0])}"
                + (f" and {len(devices) - 1} more have" if len(devices) > 1 else " has")
                + f" port {port} open, usually {what}",
                "\n".join(
                    [
                        f"Saw: port {port} accepts connections on {_some(devices, called)}.",
                        f"Means: if this is {what}, {means}",
                        f"Do: {do}",
                    ]
                ),
                Action(
                    "identify",
                    "Check what really answers there",
                    ("nmap", "-sT", "-sV", "-Pn", "-p", str(port), address),
                    needs_network=True,
                ),
                external=True,
            )
        )
    return out


def shared_network(found: list[dict], called) -> list[Finding]:
    """Smart devices on the same network as computers and storage, where one can reach the other."""
    smart = [d for d in found if d["kind"] in ("smart_home", "camera", "tv")]
    yours = [d for d in found if d["kind"] in ("computer", "nas")]
    if not smart:
        return []
    beside = f" and {len(yours)} other computers or storage devices" if yours else ""
    if len(yours) == 1:
        beside = " and 1 other computer or storage device"
    one = len(smart) == 1
    return [
        section.finding(
            "recon.network.shared",
            "smart devices beside computers",
            "info",
            "likely",
            "They answered on the same network range. Kinds are guesses.",
            f"{len(smart)} smart {'device shares' if one else 'devices share'} a network with "
            "your computers",
            "\n".join(
                [
                    f"Saw: {_some(smart, called)}, on the same network as this machine{beside}.",
                    "Means: if one is hacked, it can try everything else here directly. Smart "
                    "devices, cameras and TVs get fewer updates than computers, so they're the "
                    "usual way in.",
                    "Do: most routers have a guest network. Put smart devices on it, and check "
                    "that guests can't reach your main network. Casting and some apps may need "
                    "both on one network, so move one device first and try it.",
                ]
            ),
            external=True,
        )
    ]
