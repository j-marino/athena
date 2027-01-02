"""Network discovery: which devices are on your own network, what they are, and what to check.

This is the one part of recon that probes other devices, so it has rules of its own (decision 55,
as changed by the owner, in docs/recon-plan.md):

- It only ever looks at a range a person added with `athena recon network scope add`. A range
  must be private (RFC 1918, link-local, IPv6 ULA or link-local), at most a /22 for IPv4, and a
  network this machine is directly connected to. Nothing adds one automatically.
- It only runs when a person asks, `athena recon network scan`, after saying yes that time.
- The sending lives in `tools/recon/lan_scan.py`. This module stays pure, apart from reading this
  machine's own addresses and neighbour table through `safety.probe` and the maker list from disk.
  `judge` and `graph` take plain data and return plain data, with no clock read.

Everything a device says about itself (mDNS names, UPnP descriptions, web page titles, NetBIOS
names) is untrusted text. It's cleaned where it's read, and again here, and never goes into a
command. Commands only ever hold addresses that `ipaddress` accepted.
"""

import ipaddress
import json
import re
from collections import Counter

from athena.contract import Action, Check, Finding
from athena.core import distro
from athena.core.sanitize import sanitize, strip_ansi
from athena.domains.recon import iot, known_exploited, radio, section
from athena.safety import probe

NAME = "network"
TITLE = "Network"
ADDRESSES = ("ip", "-j", "addr", "show")
ROUTES = ("ip", "-j", "route", "show")
NEIGHBOURS = ("ip", "-j", "neigh")
MAX_IPV4_PREFIX = 22  # A /22 is 1,022 addresses: about 20 seconds of pings at the default rate.
PRIVATE = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
) + tuple(ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10"))
# Interfaces made by containers and virtual machines. Their ranges only count when named.
BRIDGES = re.compile(r"(docker\d+|br-[0-9a-f]{6,}|veth.*|virbr\d+|podman\d+|cni\d+|lxcbr\d+)")
# Ports checked on each device found: remote shells, name servers, web pages, file sharing, video
# streams, printers, MQTT and a few that say clearly what a device is (Chromecast's 8009, an
# iPhone's 62078).
PORTS = (22, 23, 53, 80, 443, 445, 554, 631, 1883, 5000, 8000, 8009, 8080, 8443, 9100, 62078)
DISCOVERY_PORTS = (80, 443)
WEB_PORTS = {80: "http", 8000: "http", 8080: "http", 443: "https", 8443: "https"}
RATE = 50  # Probes a second: one ping, one connection attempt, one query or one web request each.
MAX_RATE = 200
LIMIT = 120  # Seconds for the whole scan, after which it stops and says so.
MAX_LIMIT = 300
KINDS = {
    "router": ("router", "routers"),
    "phone": ("phone or tablet", "phones or tablets"),
    "computer": ("computer", "computers"),
    "tv": ("TV or streamer", "TVs or streamers"),
    "speaker": ("speaker", "speakers"),
    "camera": ("camera or video recorder", "cameras or video recorders"),
    "printer": ("printer", "printers"),
    "smart_home": ("smart plug, bulb or sensor", "smart plugs, bulbs or sensors"),
    "nas": ("network storage (NAS)", "network storage devices (NAS)"),
    "console": ("game console", "game consoles"),
    "unknown": ("unknown device", "unknown devices"),
}
# Example names in the hint to name a device, so it reads as something a person would type.
EXAMPLES = {
    "router": "Home router",
    "phone": "My phone",
    "computer": "Work laptop",
    "tv": "Living room TV",
    "speaker": "Kitchen speaker",
    "camera": "Front door camera",
    "printer": "Office printer",
    "smart_home": "Hall light",
    "nas": "Backup drive",
    "console": "Games console",
    "unknown": "What it is",
}
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
_GOOD_NEIGHBOUR = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP"}


class ScopeRefused(ValueError):
    """A range that can't be added to the scope, with the reason in plain words."""


def text(value: object, cap: int = 80) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(sanitize(strip_ansi(value)).split())[:cap]


# ---- This machine's own networks. Read through safety.probe only.


def local() -> dict:
    """This machine's interfaces, their networks, and its routers. Sends nothing."""
    addresses, routes = probe.run(ADDRESSES), probe.run(ROUTES)
    if not addresses.ok:
        return {"failure": addresses.failure or "failed", "interfaces": [], "gateways": {}}
    return {
        "failure": "",
        "interfaces": interfaces(addresses.stdout),
        "gateways": gateways(routes.stdout if routes.ok else ""),
    }


def interfaces(output: str) -> list[dict]:
    """Each interface from `ip -j addr show`: its name, whether it's a bridge, and its networks."""
    try:
        data = json.loads(output or "[]")
    except ValueError:
        return []
    found = []
    for link in data if isinstance(data, list) else []:
        if not isinstance(link, dict) or not isinstance(link.get("ifname"), str):
            continue
        name = link["ifname"]
        if name == "lo" or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,32}", name):
            continue
        networks, own = [], []
        for item in link.get("addr_info") or []:
            if not isinstance(item, dict):
                continue
            try:
                face = ipaddress.ip_interface(f"{item.get('local')}/{item.get('prefixlen')}")
            except ValueError:
                continue
            networks.append(str(face.network))
            own.append(str(face.ip))
        found.append(
            {
                "name": name,
                "bridge": bool(BRIDGES.fullmatch(name)),
                "up": "UP" in (link.get("flags") or []),
                "networks": networks,
                "addresses": own,
            }
        )
    return found


def gateways(output: str) -> dict[str, str]:
    """Each interface's default router, from `ip -j route show`."""
    try:
        data = json.loads(output or "[]")
    except ValueError:
        return {}
    found = {}
    for route in data if isinstance(data, list) else []:
        if isinstance(route, dict) and route.get("dst") == "default":
            try:
                address = str(ipaddress.ip_address(route.get("gateway")))
            except ValueError:
                continue
            found.setdefault(str(route.get("dev", "")), address)
    return found


def neighbours(network: str) -> dict[str, dict]:
    """The kernel's neighbour table, inside one range: address to hardware address and state."""
    result = probe.run(NEIGHBOURS)
    if not result.ok:
        return {}
    return neighbours_in(result.stdout, network)


def neighbours_in(output: str, network: str) -> dict[str, dict]:
    try:
        data, net = json.loads(output or "[]"), ipaddress.ip_network(network)
    except ValueError:
        return {}
    found = {}
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue
        try:
            address = ipaddress.ip_address(entry.get("dst"))
        except ValueError:
            continue
        if address.version != net.version or address not in net:
            continue
        states = entry.get("state") if isinstance(entry.get("state"), list) else []
        mac = str(entry.get("lladdr", "")).casefold()
        found[str(address)] = {
            "mac": mac if _MAC.fullmatch(mac) else "",
            "state": next((s for s in states if isinstance(s, str)), ""),
        }
    return found


def present(neighbour: dict) -> bool:
    return bool(neighbour.get("mac")) and neighbour.get("state") in _GOOD_NEIGHBOUR


def makers(macs: set[str]) -> dict[str, str]:
    """Makers from the system's hardware-address list, as the radio section reads them."""
    found = radio.makers(macs)
    return {mac: radio.maker_of(mac, found) for mac in macs}


# ---- The scope's rules. Pure.


def parse_range(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ScopeRefused(
            f"{text(value, 60)!r} isn't a network range, like 192.168.1.0/24."
        ) from exc


def check_range(value: str, found: list[dict], interface: str = "") -> dict:
    """The scope entry for a range, or ScopeRefused saying why it can't be added.

    It must be private, small enough, and inside a network one of this machine's interfaces is on.
    A container bridge's range only counts when that interface is named, since scanning one by
    mistake would probe containers rather than your home network.
    """
    network = parse_range(value)
    if not any(network.version == p.version and network.subnet_of(p) for p in PRIVATE):
        raise ScopeRefused(
            f"{network} isn't a private range, so Athena won't scan it. Only home and office "
            "ranges can be added: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local, and "
            "IPv6 ULA (fc00::/7) or link-local (fe80::/10). Scanning other people's networks needs "
            "their permission."
        )
    if network.version == 4 and network.prefixlen < MAX_IPV4_PREFIX:
        raise ScopeRefused(
            f"{network} has {network.num_addresses:,} addresses, which is more than Athena will "
            f"scan. Add a /{MAX_IPV4_PREFIX} or smaller, like the /24 your machine is on."
        )
    for face in found:
        if interface and face["name"] != interface:
            continue
        if face["bridge"] and face["name"] != interface:
            continue
        for own in face["networks"]:
            net = ipaddress.ip_network(own)
            if net.version == network.version and network.subnet_of(net):
                return {"range": str(network), "interface": face["name"]}
    where = f" on {interface}" if interface else ""
    raise ScopeRefused(
        f"This machine isn't directly connected to {network}{where}, so Athena won't scan it. "
        "Only a network one of your interfaces is on can be added. Container bridges, like "
        "docker0, only count with --interface NAME."
    )


def suggestions(found: list[dict]) -> list[str]:
    """Ranges a person could add, as text to copy. Never added by Athena."""
    out = []
    for face in found:
        if face["bridge"] or not face["up"]:
            continue
        for own, address in zip(face["networks"], face["addresses"], strict=False):
            net = ipaddress.ip_network(own)
            if net.version != 4 or not any(net.subnet_of(p) for p in PRIVATE[:4]):
                continue
            if net.prefixlen < MAX_IPV4_PREFIX:
                net = ipaddress.ip_network(f"{address}/24", strict=False)
            if str(net) not in out:
                out.append(str(net))
    return out


def targets(network: str, own: list[str]) -> list[str]:
    """Every address a sweep pings. IPv6 ranges are far too big to sweep, so they get none."""
    net = ipaddress.ip_network(network)
    if net.version == 6:
        return []
    return [str(a) for a in net.hosts() if str(a) not in own]


def estimate(network: str, rate: int = RATE, limit: int = LIMIT) -> dict:
    """Roughly what a scan sends and how long it takes, before anything is sent."""
    net = ipaddress.ip_network(network)
    sweep = 0 if net.version == 6 else max(net.num_addresses - 2, 1)
    # Waiting for answers: after the pings, then mDNS, SSDP, WS-Discovery and the port maps.
    fixed = 2 + 5 + 3 + 2 + 2
    seconds = min(limit, round(sweep / rate + fixed + 20 * (len(PORTS) + 3) / rate))
    return {"addresses": sweep, "seconds": seconds, "rate": rate, "limit": limit}


YOURS = (
    "Only scan a network that's yours, or one you have permission to scan. The range alone can't "
    "tell your home from a café that uses the same numbers, and Athena can't either: what it finds "
    "is remembered as this range's devices. If you're somewhere else, say no."
)


DEEP_SENT = (
    "Deep: it also tries {ports} more ports on each device, reads what SSH, telnet and FTP servers "
    "say first, and asks devices that look like a smart plug, light, TV, speaker or hub for their "
    "model and firmware (one web request, or one packet to UDP 9999 or 38899). Those questions "
    "only read: nothing is switched, and no password is tried."
)


def what_is_sent(network: str, rate: int = RATE, limit: int = LIMIT, deep: bool = False) -> str:
    """What the question before a scan says, so a person knows what they're agreeing to."""
    guess = estimate(network, rate, limit)
    sweep = (
        f"a ping to each of its {guess['addresses']:,} addresses, "
        if guess["addresses"]
        else "a ping to every device at once (IPv6 is too big to try address by address), "
    )
    return (
        f"This scans {network}, and only {network}. It sends {sweep}then asks devices to "
        "describe themselves (mDNS on 224.0.0.251, SSDP on 239.255.255.250:1900, WS-Discovery on "
        "239.255.255.250:3702 for Windows PCs, printers and cameras, and NetBIOS), tries "
        f"{len(PORTS)} common ports on each device found, and reads web pages' titles and UPnP "
        "descriptions from devices in the range. If a UPnP internet gateway answers, it also reads "
        "that router's port-forwarding list and outside address. Those are read-only: nothing is "
        "added or removed. "
        + (DEEP_SENT.format(ports=len(iot.DEEP_PORTS)) + " " if deep else "")
        + f"At most {rate} probes a second, and it stops after {limit} seconds. "
        f"It usually takes about {guess['seconds']} seconds. Ctrl+C stops it. It needs no root, "
        "and changes nothing on any device."
    )


# ---- What each device is. Pure.

# (pattern, kind, weight). A weight of 3 or more on its own makes a guess "likely".
_SERVICES = (
    (
        r"_ipps?\._tcp|_printer\._tcp|_pdl-datastream\._tcp|_scanner\._tcp|_uscan\._tcp",
        "printer",
        3,
    ),
    (r"_googlecast\._tcp", "tv", 3),
    (r"_amzn-wplay\._tcp", "tv", 3),
    (r"_airplay\._tcp", "tv", 2),
    (r"_raop\._tcp", "speaker", 2),
    (r"_spotify-connect\._tcp", "speaker", 2),
    (r"_sonos\._tcp", "speaker", 3),
    (r"_hap\._tcp|_homekit\._tcp|_matter\._tcp|_matterc\._udp", "smart_home", 2),
    (r"_hue\._tcp|_esphomelib\._tcp", "smart_home", 3),
    (r"_smb\._tcp|_afpovertcp\._tcp|_adisk\._tcp", "nas", 1),
    (r"_smb\._tcp|_afpovertcp\._tcp|_rfb\._tcp", "computer", 1),
    (r"_ssh\._tcp|_sftp-ssh\._tcp|_workstation\._tcp", "computer", 2),
    (r"_companion-link\._tcp|_apple-mobdev2\._tcp", "phone", 2),
    # Android's Nearby Share and Quick Share.
    (r"_nearbypresence\._tcp|_nearby\._tcp", "phone", 2),
    (r"_rtsp\._tcp", "camera", 2),
    (r"_mqtt\._tcp", "smart_home", 1),
    (r"_shelly\._tcp|_wled\._tcp|_ewelink\._tcp|_miio\._udp", "smart_home", 3),
    (r"_matterc\._udp", "smart_home", 2),
    (r"_home-assistant\._tcp", "smart_home", 3),
    (r"_meshcop\._udp", "smart_home", 1),
    (r"_androidtvremote2\._tcp", "tv", 3),
    (r"_axis-video\._tcp", "camera", 3),
)
_MODELS = (
    (r"iphone|ipad|ipod|pixel|galaxy|sm-[a-z]\d", "phone", 3),
    (r"macbook|imac|mac(mini|pro)|thinkpad|laptop|desktop", "computer", 3),
    (r"appletv|chromecast|google tv|fire ?tv|roku|bravia|shield|smart ?tv|webos|tizen", "tv", 3),
    (r"audioaccessory|homepod|google home|nest (mini|audio|hub)|echo|sonos|speaker", "speaker", 3),
    (
        r"officejet|laserjet|deskjet|envy|pixma|ecotank|workforce|mfc-|hl-|dcp-|printer",
        "printer",
        3,
    ),
    (r"diskstation|synology|qnap|readynas|my ?cloud|truenas|nas\b", "nas", 3),
    (r"camera|ipcam|nvr|dvr|doorbell|hikvision|dahua|reolink|tapo c\d", "camera", 3),
    (
        r"plug|bulb|light|switch|thermostat|sensor|hue bridge|shelly|kasa|tasmota|esphome",
        "smart_home",
        3,
    ),
    (r"playstation|xbox|nintendo|switch console|steam ?deck", "console", 3),
    (r"router|gateway|hub\b|modem|livebox|fritz|smart hub|access point", "router", 2),
)
_MAKERS = (
    (
        r"hikvision|dahua|reolink|amcrest|axis comm|wyze|arlo|ring llc|foscam|lorex|swann|"
        r"uniview|hanwha",
        "camera",
        2,
    ),
    (
        r"espressif|tuya|shelly|allterco|signify|philips lighting|lifx|wiz connected|sengled|"
        r"ecobee|nest labs|lumi united|itead|meross|govee|belkin",
        "smart_home",
        2,
    ),
    (r"roku|vizio|hisense|tcl|sky uk|nvidia|vestel|funai", "tv", 2),
    (r"samsung|lg electronics|lg innotek|sony", "tv", 1),
    (r"sonos|bose|harman|bang & olufsen", "speaker", 3),
    (r"amazon", "speaker", 1),
    (r"amazon", "tv", 1),
    (r"hewlett|hp inc|brother|canon|seiko epson|epson|xerox|lexmark|kyocera|ricoh", "printer", 2),
    (r"synology|qnap|asustor", "nas", 3),
    (r"western digital|buffalo", "nas", 1),
    (r"nintendo|sony interactive|valve", "console", 3),
    (
        r"sagemcom|technicolor|arris|zyxel|mikrotik|avm|eero|linksys|ubiquiti|netgear|tp-link|asustek|d-link|huawei|nokia|askey|sercomm|draytek",
        "router",
        1,
    ),
    (r"apple", "phone", 1),
    (r"oneplus|xiaomi|motorola|oppo|vivo|realme|honor|google|samsung|huawei", "phone", 1),
    (
        r"intel|liteon|azurewave|dell|lenovo|hon hai|micro-star|gigabyte|framework|raspberry|"
        r"apple|asustek|realtek",
        "computer",
        1,
    ),
)
_PORT_KINDS = (
    ((9100,), "printer", 2),
    ((631,), "printer", 1),
    ((554,), "camera", 2),
    ((8009,), "tv", 2),
    ((62078,), "phone", 3),
    ((1883,), "smart_home", 1),
    ((445, 5000), "nas", 2),
    ((22,), "computer", 1),
    ((445,), "computer", 1),
    *iot.DEEP_PORT_KINDS,
)
_SSDP_TYPES = (
    (r"InternetGatewayDevice|WANDevice|WFADevice", "router", 3),
    (r"MediaRenderer|dial-multiscreen", "tv", 2),
    (r"roku:ecp", "tv", 3),
    (r"ZonePlayer", "speaker", 3),
    (r"MediaServer", "nas", 1),
    (r"device:Printer", "printer", 3),
    (r"DigitalSecurityCamera|NetworkCamera", "camera", 3),
)
# WS-Discovery's device types, as a PC, printer or ONVIF camera names itself.
_WSD_TYPES = (
    (r"PrintDeviceType|ScanDeviceType", "printer", 3),
    (r"NetworkVideoTransmitter|NetworkVideoDisplay", "camera", 3),
    (r"pub:Computer", "computer", 2),
)
# The only source whose evidence alone can't make a guess "likely". Two agreeing sources can.
LONE_SOURCE = "wsd"
# What a router's outside address can be, and what's said about each. The address itself is never
# printed or remembered: only its kind.
OUTSIDE = {
    "public": "a public address, so the internet can reach it",
    "private": "a private address, so another router sits in front of it",
    "carrier": "a carrier's shared address, so another router sits in front of it",
    "none": "no outside address, so nothing outside can reach it",
    "unknown": "an address Athena couldn't read",
}
TAILSCALE_PORT = 41641  # UDP, its default (tailscale.com/kb/1082/firewall-ports).
CARRIER = ipaddress.ip_network("100.64.0.0/10")  # RFC 6598 shared address space.


# How each system names itself when it asks for an address (DHCP option 60).
_DHCP = (
    (r"android-dhcp", "phone", "Android"),
    (r"msft ", "computer", "Windows"),
    (r"dhcpcd-.*linux", "computer", "Linux"),
)


def classify(device: dict) -> dict:
    """A device's kind, how sure that is, and why. A guess from what it said, so never certain."""
    if device.get("gateway"):
        return {"kind": "router", "confidence": "likely", "why": ["it's your default router"]}
    score: Counter = Counter()
    why: dict[str, list[str]] = {}
    sources: dict[str, set[str]] = {}

    def add(kind: str, weight: int, reason: str, source: str) -> None:
        score[kind] += weight
        sources.setdefault(kind, set()).add(source)
        if reason not in why.setdefault(kind, []):
            why[kind].append(reason)

    if device.get("said_kind") in KINDS:
        what = device.get("what") or KINDS[device["said_kind"]][0]
        add(device["said_kind"], 5, f"it announces itself as a {what}", "announced")
    for service in device.get("services", []):
        for pattern, kind, weight in _SERVICES:
            if re.fullmatch(pattern, service):
                add(kind, weight, f"it offers {service}", "mdns")
    model_text = " ".join(
        [*device.get("models", []), *(device.get("names", [])[:3]), device.get("title", "")]
    ).casefold()
    for pattern, kind, weight in _MODELS:
        if re.search(pattern, model_text):
            add(kind, weight, "its model or name says so", "model")
            break
    maker = device.get("maker", "").casefold()
    for pattern, kind, weight in _MAKERS:
        if maker and re.search(pattern, maker):
            add(kind, weight, f"{device['maker']} makes them", "maker")
    ports = set(device.get("ports", []))
    for needed, kind, weight in _PORT_KINDS:
        if set(needed) <= ports:
            add(kind, weight, f"port {'+'.join(map(str, needed))} is open", "ports")
    for pattern, kind, weight in _SSDP_TYPES:
        if any(re.search(pattern, t) for t in device.get("upnp_types", [])):
            add(kind, weight, "its UPnP description says so", "upnp")
    if device.get("igd"):
        add("router", 3, "it offers UPnP port forwarding", "upnp")
    for pattern, kind, weight in _WSD_TYPES:
        if any(re.search(pattern, t) for t in device.get("wsd_types", [])):
            add(kind, weight, "WS-Discovery says it is one", LONE_SOURCE)
    if device.get("random_mac"):
        add("phone", 1, "it uses a private (random) hardware address, as phones do", "address")
    if {"Dropbox", "Steam"} & set(device.get("programs", [])):
        add("computer", 3, "it runs a desktop program", "programs")
    for pattern, kind, words in _DHCP:
        if re.match(pattern, device.get("dhcp", ""), re.IGNORECASE):
            add(kind, 4, f"it asked for its address the way {words} does", "dhcp")
    if any(re.match(r"android[-_]", n, re.IGNORECASE) for n in device.get("names", [])):
        add("phone", 3, "its name starts with android", "model")
    if device.get("netbios"):
        add("computer", 1, "it has a Windows network name", "netbios")
    if not score:
        return {"kind": "unknown", "confidence": "possible", "why": []}
    order = list(KINDS)
    kind, best = min(score.items(), key=lambda item: (-item[1], order.index(item[0])))
    # Two sources must agree before a guess is "likely". WS-Discovery alone never makes one.
    agreed = sources[kind] != {LONE_SOURCE}
    confidence = "likely" if best >= 3 and agreed else "possible"
    return {"kind": kind, "confidence": confidence, "why": why[kind]}


# ---- Judging a scan. Pure.


def devices(data: dict) -> list[dict]:
    """Every device found, checked again and classified, in address order."""
    try:
        network = ipaddress.ip_network(data.get("range", ""))
    except ValueError:
        return []
    own = set(data.get("self", []))
    gateway = data.get("gateway", "")
    known = data.get("known") if isinstance(data.get("known"), dict) else {}
    previous = int(data.get("previous_scans", 0) or 0)
    found = []
    hosts = data.get("hosts") if isinstance(data.get("hosts"), dict) else {}
    for address, raw in hosts.items():
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if ip not in network or address in own or not isinstance(raw, dict):
            continue
        device = _device(address, raw, address == gateway)
        remembered = known.get(device["mac"]) if device["mac"] else None
        device["label"] = text(remembered.get("label", ""), 60) if remembered else ""
        device["new"] = bool(previous and device["mac"] and not remembered)
        device.update(classify(device))
        if device["what"] and device["kind"] != device["said_kind"]:
            device["what"] = ""  # Something stronger says it's another kind, so don't mix them.
        found.append(device)
    return sorted(found, key=lambda d: ipaddress.ip_address(d["address"]))


def _device(address: str, raw: dict, gateway: bool) -> dict:
    mac = str(raw.get("mac", "")).casefold()
    mac = mac if _MAC.fullmatch(mac) else ""
    upnp = raw.get("upnp") if isinstance(raw.get("upnp"), dict) else {}
    mdns = raw.get("mdns") if isinstance(raw.get("mdns"), dict) else {}
    web = raw.get("web") if isinstance(raw.get("web"), dict) else {}
    # Best first: what a service calls itself, then UPnP's friendly name, then host names.
    wsd = raw.get("wsd") if isinstance(raw.get("wsd"), dict) else {}
    names = [text(n, 60) for n in _strings(mdns.get("names"))]
    if upnp.get("friendly_name"):
        names.append(text(upnp["friendly_name"], 60))
    names += [text(n, 60) for n in _strings(wsd.get("names"))]
    names += [text(n, 60) for n in _strings(mdns.get("hosts"))]
    if raw.get("netbios"):
        names.append(text(raw["netbios"], 15))
    txt = mdns.get("txt") if isinstance(mdns.get("txt"), dict) else {}
    models = [text(v, 60) for k, v in txt.items() if k in ("md", "model", "am", "rpmd", "ty")]
    models += [text(upnp.get(k, ""), 60) for k in ("model", "description") if upnp.get(k)]
    models = [m for m in dict.fromkeys(models) if re.search(r"[A-Za-z0-9]", m)]
    services = []
    for item in mdns.get("services", []) if isinstance(mdns.get("services"), list) else []:
        kind = item.get("type") if isinstance(item, dict) else None
        if isinstance(kind, str) and re.fullmatch(r"_[a-z0-9-]{1,30}\._(tcp|udp)", kind):
            services.append(kind)
    ports = sorted({p for p in raw.get("ports", []) if isinstance(p, int) and 0 < p < 65536})
    pages = {}
    for port, page in web.items():
        if str(port).isdigit() and isinstance(page, dict):
            pages[int(port)] = {
                "scheme": "https" if page.get("scheme") == "https" else "http",
                "status": page.get("status") if isinstance(page.get("status"), int) else None,
                "server": text(page.get("server", ""), 60),
                "title": text(page.get("title", ""), 80),
            }
    said = iot.facts(raw, text)
    models += said["models"]
    if said["name"]:
        names.insert(0, said["name"])
    maker = text(raw.get("maker", ""), 60) or text(upnp.get("manufacturer", ""), 60)
    return {
        "address": address,
        "mac": mac,
        "random_mac": bool(mac) and bool(int(mac[:2], 16) & 0x02),
        "maker": maker,
        # Some devices put their address in their name. It's taken out, so the remembered
        # names never hold an address.
        "names": _readable_first(
            [re.sub(rf"\s*[-:]?\s*{re.escape(address)}\s*", "", n).strip() for n in names]
        )[:6],
        "models": [m for m in dict.fromkeys(models) if m][:4],
        "what": said["what"],
        "said_kind": said["kind"],
        "waiting": said["waiting"],
        "locked": said["locked"],
        "why_open": said["why_open"],
        "firmware": said["firmware"],
        "banners": said["banners"],
        "dhcp": text((raw.get("dhcp") or {}).get("vendor", ""), 60)
        if isinstance(raw.get("dhcp"), dict)
        else "",
        "programs": [text(p, 20) for p in _strings(raw.get("programs"))][:5],
        "asks_for": [text(a, 40) for a in _strings(raw.get("asks_for"))][:8],
        "services": sorted(set(services)),
        "ports": ports,
        "web": pages,
        "title": next((p["title"] for p in pages.values() if p["title"]), ""),
        "upnp_types": [text(t, 120) for t in _strings(upnp.get("device_types"))][:10],
        "igd": upnp.get("igd") is True,
        "port_maps": _port_maps_in(raw.get("port_maps")),
        "wsd_types": [text(t, 120) for t in _strings(wsd.get("types"))][:10],
        "upnp_name": text(upnp.get("friendly_name", ""), 60),
        "netbios": text(raw.get("netbios", ""), 15),
        "gateway": gateway,
        "ping": raw.get("ping") is True,
    }


MAX_PORT_MAPS = 20


def _port_maps_in(value: object) -> dict | None:
    """A router's port maps as the scan read them, checked again. None when none were read."""
    if not isinstance(value, dict):
        return None
    mappings = []
    for item in value.get("mappings") if isinstance(value.get("mappings"), list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("external"), int):
            continue
        protocol = item.get("protocol") if item.get("protocol") in ("TCP", "UDP") else ""
        if not (0 < item["external"] < 65536 and protocol):
            continue
        client = item.get("client") if isinstance(item.get("client"), str) else ""
        mappings.append(
            {
                "external": item["external"],
                "internal": item["internal"]
                if isinstance(item.get("internal"), int) and 0 < item["internal"] < 65536
                else 0,
                "protocol": protocol,
                "client": client if _is_ipv4(client) else "",
                "enabled": item.get("enabled") is True,
                "description": text(item.get("description", ""), 40),
            }
        )
        if len(mappings) >= MAX_PORT_MAPS:
            break
    return {
        "outside": value.get("outside") if value.get("outside") in OUTSIDE else "unknown",
        "mappings": mappings,
        "unreadable": value.get("unreadable") if isinstance(value.get("unreadable"), int) else 0,
        "truncated": value.get("truncated") is True,
        "problem": text(value.get("problem", ""), 120),
    }


def _is_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def outside_kind(address: str) -> str:
    """What a router's outside address is, as one word. The address itself is never returned."""
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        return "unknown"
    if ip.is_unspecified:
        return "none"
    if ip in CARRIER:
        return "carrier"
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return "private"
    return "public" if ip.is_global else "unknown"


# Names a phone makes up for a service, like a UUID or "_!@#$%_runestone_...". Kept, but shown
# after a name a person might recognise.
_GENERATED = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}|[0-9a-f]{16,}|^[^A-Za-z0-9]", re.IGNORECASE)


def _readable_first(names: list[str]) -> list[str]:
    seen: dict[str, str] = {}
    for name in names:
        if name and name.casefold() not in seen:
            seen[name.casefold()] = name
    unique = list(seen.values())
    return [n for n in unique if not _GENERATED.search(n)] + [
        n for n in unique if _GENERATED.search(n)
    ]


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)][:20] if isinstance(value, list) else []


def shown_name(device: dict) -> str:
    """How a device is named on screen: your label, else the name it gave, else its address."""
    return device.get("label") or (device["names"][0] if device["names"] else device["address"])


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    found = devices(data)
    checks = _checks(data)
    findings = [_device_finding(d) for d in found]
    findings += _summary(data, found)
    findings += _camera(found) + _telnet(found) + _plain_web(found) + _upnp(found)
    findings += _doors(data, found) + _changed(data, found)
    findings += _mqtt(found) + _unknown(found) + _new(found)
    findings += iot.findings(found, called) + iot.shared_network(found, called)
    findings += known_exploited.findings(found, text(data.get("today", ""), 10))
    findings.append(_sent(data))
    return findings, checks


_STEP_NAMES = {
    "ping": "a ping to each address",
    "neighbours": "the neighbour table's hardware addresses",
    "tcp": "connection attempts to find devices that don't answer pings",
    "mdns": "names and services from mDNS",
    "ssdp": "UPnP devices, from SSDP",
    "upnp": "UPnP descriptions",
    "upnp_maps": "the router's port maps, read only",
    "wsd": "names and kinds from WS-Discovery",
    "netbios": "Windows network names",
    "ports": "open ports",
    "web": "web page titles",
    "makers": "the makers' names",
    "identify": "smart devices' models, firmware and riskier ports",
}
CHECK_NAMES = {f"recon.network.{step}": words for step, words in _STEP_NAMES.items()} | {
    "recon.network.time": "the whole range, before the scan stopped"
}


def _checks(data: dict) -> list[Check]:
    steps = data.get("steps") if isinstance(data.get("steps"), dict) else {}
    checks = []
    for step in _STEP_NAMES:
        entry = steps.get(step)
        if step == "identify" and not data.get("deep"):
            reason = "Only a deep scan asks. Add --deep to include it."
            checks.append(Check("recon.network.identify", "skipped", reason))
            continue
        if not isinstance(entry, dict):
            checks.append(Check(f"recon.network.{step}", "skipped", "It didn't run."))
            continue
        status = (
            entry.get("status") if entry.get("status") in ("ran", "skipped", "failed") else "failed"
        )
        checks.append(Check(f"recon.network.{step}", status, text(entry.get("reason", ""), 300)))
    stopped = data.get("stopped", "")
    if stopped:
        reason = (
            "You stopped it with Ctrl+C, so some devices or ports may be missing."
            if stopped == "interrupted"
            else f"It reached its {data.get('limit', LIMIT)}-second limit, so some devices or "
            "ports may be missing. Add --time-limit to give it longer."
        )
        checks.append(Check("recon.network.time", "failed", reason))
    else:
        checks.append(Check("recon.network.time", "ran"))
    return checks


def _kind_word(device: dict) -> str:
    return device["what"] or KINDS[device["kind"]][0]


def _device_finding(device: dict) -> Finding:
    kind = _kind_word(device)
    sure = "" if device["kind"] == "unknown" else f", {device['confidence']}"
    name = shown_name(device)
    head = name if name == device["address"] else f"{name} ({device['address']})"
    title = f"{head}: {kind}{sure}" + (f", {device['maker']}" if device["maker"] else "")
    if device["new"]:
        title += ", new since your last scan"
    saw = [f"Saw: {device['address']}"]
    if device["mac"]:
        made = device["maker"] or (
            "a private (random) address, so no maker" if device["random_mac"] else "maker unknown"
        )
        saw[0] += f", hardware address {device['mac']} ({made})"
    if device["names"]:
        saw.append(f"  Names it gave: {'; '.join(device['names'])}")
    if device["models"]:
        saw.append(f"  Model: {'; '.join(device['models'])}")
    if device["firmware"]:
        saw.append(f"  Firmware: {device['firmware']}")
    if device["services"]:
        saw.append(f"  Services (mDNS): {', '.join(device['services'])}")
    if device["ports"]:
        saw.append(f"  Open ports: {', '.join(map(str, device['ports']))}")
    for port, page in sorted(device["web"].items()):
        bits = [b for b in (page["title"] and f"title {page['title']!r}", page["server"]) if b]
        if bits:
            saw.append(f"  Web page on {port}: {', '.join(bits)}")
    for port, words in sorted(device["banners"].items()):
        saw.append(f"  Says on {port}: {words}")
    if device["programs"]:
        saw.append(f"  Runs: {', '.join(device['programs'])}")
    if device["asks_for"]:
        saw.append(f"  Looks for: {', '.join(device['asks_for'])}")
    if device["kind"] == "unknown":
        means = "Means: Athena couldn't tell what this is. It said nothing that names a kind."
    else:
        means = f"Means: probably a {kind}, because {', '.join(device['why'])}. This is a guess."
    do = (
        "Do: if you know what it is, give it a name, so later scans show it: "
        f'athena recon network name {device["mac"]} "{EXAMPLES[device["kind"]]}".'
        if device["mac"]
        else "Do: nothing, unless you don't recognise it."
    )
    actions = [_look(device["address"])]
    return section.finding(
        "recon.network.device",
        device["mac"] or device["address"],
        "info",
        device["confidence"],
        "From what the device said about itself, its maker and its open ports.",
        title,
        "\n".join([*saw, means, do]),
        *actions,
        external=True,
    )


def _look(address: str) -> Action:
    ip = str(ipaddress.ip_address(address))
    return Action(
        "ports",
        "Check its ports yourself",
        ("nmap", "-sT", "-Pn", "-p", ",".join(map(str, PORTS)), ip),
        needs_network=True,
    )


def _summary(data: dict, found: list[dict]) -> list[Finding]:
    counts = Counter(d["kind"] for d in found)
    parts = [f"{n} {KINDS[k][0] if n == 1 else KINDS[k][1]}" for k in KINDS if (n := counts.get(k))]
    network = data.get("range", "")
    saw = (
        f"Saw: {len(found)} devices on {network}, besides this machine: {', '.join(parts)}."
        if found
        else f"Saw: no devices on {network} besides this machine."
    )
    return [
        section.finding(
            "recon.network.devices",
            network or "network",
            "info",
            "possible",
            "Kinds are guessed from makers, services and open ports.",
            f"{len(found)} {'device' if len(found) == 1 else 'devices'} on your network",
            "\n".join(
                [
                    saw,
                    "Means: each kind is a guess from what the device said about itself, its maker "
                    "and its open ports. Phones often hide their maker behind a random address.",
                    "Do: go through the list and check you recognise each one. Name the ones you "
                    "know, so a new one stands out next time.",
                ]
            ),
            Action(
                "devices", "See what Athena remembers", ("athena", "recon", "network", "devices")
            ),
            Action("neigh", "See the devices this machine has talked to", ("ip", "neigh")),
        )
    ]


def called(device: dict) -> str:
    """A device's name and address, or its model if it gave no name, or just its address."""
    name = shown_name(device)
    if name == device["address"] and device["models"]:
        name = device["models"][0]
    return name if name == device["address"] else f"{name} ({device['address']})"


def _who(devices: list[dict]) -> str:
    return "; ".join(called(d) for d in devices[:10])


def _camera(found: list[dict]) -> list[Finding]:
    out = []
    for device in found:
        if device["kind"] != "camera":
            continue
        open_ports = [p for p in (23, 554) if p in device["ports"]]
        if not open_ports:
            continue
        ip = device["address"]
        telnet = 23 in open_ports
        what = " and ".join({23: "telnet (23)", 554: "RTSP video (554)"}[p] for p in open_ports)
        out.append(
            section.finding(
                "recon.network.camera_open",
                device["mac"] or ip,
                "high" if telnet else "medium",
                device["confidence"],
                "The kind is guessed; the open ports were checked.",
                f"A camera, {shown_name(device)}, has {what} open",
                "\n".join(
                    [
                        f"Saw: {called(device)} looks like a camera or video "
                        f"recorder, and answers on {what}.",
                        "Means: "
                        + (
                            "telnet is an old remote login with no encryption. Cameras with it "
                            "open are a favourite target of botnets like Mirai, which log in "
                            "with factory passwords. "
                            if telnet
                            else ""
                        )
                        + (
                            "RTSP serves the video stream. Many cameras let anyone on the "
                            "network watch it without a password, or with a default one."
                            if 554 in open_ports
                            else ""
                        ),
                        "Do: open the camera's app or web page, change any default password, "
                        "update its firmware, and turn off telnet and RTSP if you don't use them. "
                        "If it can't be fixed, put it on a guest network.",
                    ]
                ),
                Action(
                    "rtsp",
                    "Check whether the stream needs a password",
                    ("ffprobe", f"rtsp://{ip}:554/"),
                    needs_network=True,
                ),
                _look(ip),
            )
        )
    return out


def _telnet(found: list[dict]) -> list[Finding]:
    devices = [d for d in found if 23 in d["ports"] and d["kind"] != "camera"]
    if not devices:
        return []
    return [
        section.finding(
            "recon.network.telnet",
            ",".join(d["address"] for d in devices),
            "medium",
            "certain",
            "A connection to port 23 was accepted.",
            f"{len(devices)} {'device has' if len(devices) == 1 else 'devices have'} telnet open",
            "\n".join(
                [
                    f"Saw: telnet (port 23) open on {_who(devices)}.",
                    "Means: telnet is a remote login with no encryption, so its password crosses "
                    "the network as plain text. Botnets try factory passwords on it.",
                    "Do: turn telnet off in the device's settings, or update its firmware. If it "
                    "can't be turned off, keep the device on a guest network.",
                ]
            ),
            *[_look(d["address"]) for d in devices[:3]],
        )
    ]


def _plain_web(found: list[dict]) -> list[Finding]:
    plain = [
        d
        for d in found
        if any(page["scheme"] == "http" and page["status"] for page in d["web"].values())
    ]
    if not plain:
        return []
    lines = []
    for device in plain[:12]:
        ports = [
            p for p, page in device["web"].items() if page["scheme"] == "http" and page["status"]
        ]
        secure = any(
            page["scheme"] == "https" and page["status"] for page in device["web"].values()
        )
        lines.append(
            f"  {called(device)}: HTTP on {', '.join(map(str, ports))}"
            + ("; it has HTTPS too" if secure else "; no HTTPS")
        )
    first = plain[0]
    port = next(p for p, page in first["web"].items() if page["scheme"] == "http")
    return [
        section.finding(
            "recon.network.plain_web",
            ",".join(d["address"] for d in plain),
            "low",
            "certain",
            "A web page answered over plain HTTP.",
            f"{len(plain)} {'device has' if len(plain) == 1 else 'devices have'} a web page over "
            "plain HTTP",
            "\n".join(
                [
                    "Saw: these answer web requests without encryption:",
                    *lines,
                    "Means: if it's a settings page, the password you type there crosses your "
                    "network as plain text, so anything else on the Wi-Fi could read it. Most "
                    "home routers and smart devices work this way.",
                    "Do: use the HTTPS address where there is one. Give each device its own "
                    "strong password, and don't log in to them over a network you don't trust.",
                ]
            ),
            Action(
                "head",
                "See what the page says about itself",
                ("curl", "-sI", f"http://{_url_host(first['address'])}:{port}/"),
                needs_network=True,
            ),
        )
    ]


def _url_host(address: str) -> str:
    ip = ipaddress.ip_address(address)
    return f"[{ip}]" if ip.version == 6 else str(ip)


def _upnp(found: list[dict]) -> list[Finding]:
    routers = [d for d in found if d["igd"]]
    if not routers:
        return []
    router = routers[0]
    ip = router["address"]
    return [
        section.finding(
            "recon.network.upnp_igd",
            router["mac"] or ip,
            "low",
            "likely",
            "Its UPnP description lists port forwarding.",
            f"{shown_name(router)} lets devices open ports through UPnP",
            "\n".join(
                [
                    f"Saw: {called(router)} offers UPnP port forwarding (an "
                    "Internet Gateway Device).",
                    "Means: any device on your network can ask it to open a port from the "
                    "internet to itself, without a password. Games consoles and video calls use "
                    "this. So does malware on a hacked camera or plug.",
                    "Do: if nothing you use needs it, turn UPnP off in the router's settings. "
                    "To see what it has opened now, list its forwards with upnpc (from the "
                    "miniupnpc package). If something needs a port later, add that one by hand.",
                ]
            ),
            Action("open", "Open the router's settings", ("xdg-open", f"http://{_url_host(ip)}/")),
            Action("list", "List the ports UPnP opened", ("upnpc", "-l"), needs_network=True),
        )
    ]


def _doors(data: dict, found: list[dict]) -> list[Finding]:
    """Each port a router forwards from outside to a device, as its own port-map list says."""
    by_address = {d["address"]: d for d in found}
    scope = ipaddress.ip_network(data.get("range", "0.0.0.0/32"), strict=False)
    out = []
    for router in found:
        maps = router.get("port_maps")
        if not maps:
            continue
        for item in maps["mappings"]:
            if not item["enabled"]:
                continue
            where = _leads_to(item["client"], by_address, data, scope)
            proto, ext = item["protocol"], item["external"]
            if maps["outside"] == "public":
                means = (
                    f"the router's outside address is public, so anyone on the internet can reach "
                    f"{where} on that port, if it answers there. Scanners look for exactly this."
                )
                severity = "medium"
            elif maps["outside"] in ("private", "carrier"):
                means = (
                    f"the router's outside address is {OUTSIDE[maps['outside']].split(', ')[0]}, "
                    "so the internet can't reach it through this router alone. Another router may "
                    "still be in front of it, so check that one too."
                )
                severity = "low"
            elif maps["outside"] == "none":
                means = "the router has no outside address, so nothing outside can reach this port."
                severity = "low"
            else:
                means = (
                    "Athena couldn't tell whether the router's outside address is public, so "
                    "treat the port as open until you check."
                )
                severity = "medium"
            fix = (
                f"Do: in the router's port forwarding (or NAT) list, delete the rule for {proto} "
                f"port {ext} to {where}, then save. If nothing you use needs UPnP, turn it off "
                "there too. To list what's open, run upnpc -l (from the miniupnpc package)."
            )
            if proto == "UDP" and item["internal"] == TAILSCALE_PORT:
                severity = "info"
                means = (
                    "probably Tailscale, which opens this port itself so its devices can connect "
                    "directly. It answers only devices on its own network. This is a guess from "
                    "the port number."
                )
                fix = "Do: nothing, if that device runs Tailscale. If it doesn't, close the port."
            said = f", named '{item['description']}' by it" if item["description"] else ""
            out.append(
                section.finding(
                    "recon.network.port_open",
                    f"{router['mac'] or router['address']} {proto} {ext}",
                    severity,
                    "certain",
                    "The router's own port-map list, read without changing it.",
                    f"Port {ext} {proto} from outside leads to {where}",
                    "\n".join(
                        [
                            f"Saw: {shown_name(router)} forwards {proto} port {ext} to port "
                            f"{item['internal']} on {where}{said}.",
                            f"Means: {means}",
                            fix,
                        ]
                    ),
                    Action(
                        "open",
                        "Open the router's settings",
                        ("xdg-open", f"http://{_url_host(router['address'])}/"),
                    ),
                )
            )
    return out


def _leads_to(client: str, by_address: dict, data: dict, scope) -> str:
    if not client:
        return "an address Athena couldn't read"
    if client in data.get("self", []):
        return "this machine"
    if client in by_address:
        return called(by_address[client])
    if ipaddress.ip_address(client) in scope:
        return "a device Athena didn't find in this scan"
    return "an address outside your scope"


def _changed(data: dict, found: list[dict]) -> list[Finding]:
    """A port that's newly open, or a device whose kind changed, since the last finished scan."""
    if not data.get("previous_scans"):
        return []
    changes = compare(data.get("known") or {}, found)
    by_mac = {d["mac"]: d for d in found if d["mac"]}
    opened = [
        f"{called(by_mac[mac])}: {', '.join(map(str, p['opened']))}"
        for mac, p in changes["ports"].items()
        if p["opened"] and mac in by_mac
    ]
    switched = [
        f"{called(by_mac[mac])} from {KINDS[c['from']][0]} to {KINDS[c['to']][0]}"
        for mac, c in changes["kinds"].items()
        if mac in by_mac
    ]
    if not (opened or switched):
        return []
    lines = []
    if opened:
        lines.append(f"Saw: ports now open that weren't before: {'; '.join(opened[:10])}.")
    if switched:
        lines.append(f"Saw: kind changed: {'; '.join(switched[:10])}. Kinds are guesses.")
    lines += [
        "Means: a newly open port is a service that started or was turned on. A kind change "
        "usually means the device's services changed.",
        "Do: see every change since the last scan, including devices not seen this time, with "
        "athena recon network changes.",
    ]
    return [
        section.finding(
            "recon.network.changed",
            "changes",
            "low",
            "certain",
            "Compared with the last finished scan, from what was saved.",
            "Changes since your last scan",
            "\n".join(lines),
            Action("changes", "See every change", ("athena", "recon", "network", "changes")),
        )
    ]


def _mqtt(found: list[dict]) -> list[Finding]:
    out = []
    for device in found:
        if 1883 not in device["ports"]:
            continue
        ip = device["address"]
        out.append(
            section.finding(
                "recon.network.mqtt",
                device["mac"] or ip,
                "medium",
                "certain",
                "A connection to port 1883 was accepted.",
                f"{shown_name(device)} runs MQTT without encryption",
                "\n".join(
                    [
                        f"Saw: {called(device)} accepts connections on 1883, MQTT's plain port.",
                        "Means: MQTT is how many smart home devices send readings and take "
                        "orders. On 1883 nothing is encrypted, and many brokers let anyone "
                        "connect with no password, read every message and send commands.",
                        "Do: check whether it asks for a password, with the command below. If "
                        "anything prints, set a username and password on the broker, or move it "
                        "to 8883 with TLS.",
                    ]
                ),
                Action(
                    "subscribe",
                    "See if it shares messages without a password",
                    ("mosquitto_sub", "-h", ip, "-t", "#", "-v", "-C", "5", "-W", "5"),
                    needs_network=True,
                ),
            )
        )
    return out


def _maker_list_update() -> tuple[Action, ...]:
    """Updating hwdata gets a newer maker list. Offered only where Athena knows the command."""
    argv = distro.command("upgrade", "hwdata")
    if not argv:
        return ()
    return (
        Action("update", "Update the maker list", argv, effect="system_change", needs_root=True),
    )


def _unknown(found: list[dict]) -> list[Finding]:
    random_ones = [d for d in found if d["mac"] and d["random_mac"] and not d["maker"]]
    unlisted = [d for d in found if d["mac"] and not d["random_mac"] and not d["maker"]]
    out = []
    if unlisted:
        out.append(
            section.finding(
                "recon.network.unknown_maker",
                ",".join(d["mac"] for d in unlisted),
                "low",
                "certain",
                "The address's first half isn't in the system's maker list.",
                f"{len(unlisted)} {'device has' if len(unlisted) == 1 else 'devices have'} a maker "
                "Athena couldn't name",
                "\n".join(
                    [
                        f"Saw: {_who(unlisted)}. Their hardware addresses aren't in your "
                        "system's maker list (hwdata's oui.txt).",
                        "Means: usually a small or new maker, or an old list. Rarely, a device "
                        "that made its address up.",
                        "Do: check you recognise each one: its web page or name may say what it "
                        "is. Updating hwdata gets a newer list.",
                    ]
                ),
                *_maker_list_update(),
            )
        )
    if random_ones:
        out.append(
            section.finding(
                "recon.network.private_address",
                ",".join(d["mac"] for d in random_ones),
                "info",
                "certain",
                "The address's locally administered bit is set.",
                f"{len(random_ones)} {'device uses' if len(random_ones) == 1 else 'devices use'} a "
                "private Wi-Fi address",
                "\n".join(
                    [
                        f"Saw: {_who(random_ones)} use made-up hardware addresses.",
                        "Means: phones, tablets and laptops do this on purpose, so networks can't "
                        "follow them around. So the maker can't be named. It's normal.",
                        "Do: check you recognise them. A phone's settings show its private "
                        "address for this network, so you can match it and name it.",
                    ]
                ),
            )
        )
    return out


def _new(found: list[dict]) -> list[Finding]:
    fresh = [d for d in found if d["new"]]
    if not fresh:
        return []
    return [
        section.finding(
            "recon.network.new_device",
            ",".join(d["mac"] for d in fresh),
            "low",
            "certain",
            "Its hardware address wasn't in any earlier scan of this range.",
            f"{len(fresh)} new {'device' if len(fresh) == 1 else 'devices'} since your last scan",
            "\n".join(
                [
                    f"Saw, and not in earlier scans: {_who(fresh)}.",
                    "Means: something joined your network: a guest's phone, a new gadget, or a "
                    "phone that changed its private address. Rarely, someone who shouldn't be "
                    "there.",
                    "Do: check you know what each one is, and name it. If you don't, change your "
                    "Wi-Fi password: everything you own will need it again, and nothing else "
                    "gets back in.",
                ]
            ),
            Action(
                "devices",
                "See every device Athena remembers",
                ("athena", "recon", "network", "devices"),
            ),
        )
    ]


HEAR_NAMES = {
    "hear_mdns": "announcements over mDNS",
    "hear_ssdp": "announcements from UPnP devices",
    "hear_wsd": "announcements from Windows PCs, printers and cameras",
    "hear_shelly": "announcements from older Shelly devices",
    "hear_tuya": "announcements from Tuya smart devices",
    "hear_programs": "announcements from Dropbox, Spotify and Steam",
}
CHECK_NAMES |= {f"recon.network.{step}": words for step, words in HEAR_NAMES.items()} | {
    "recon.network.silent": "devices that announce nothing"
}


def judge_heard(data: dict) -> tuple[list[Finding], list[Check]]:
    """What `athena recon network listen` heard. A device that's quiet isn't shown to be absent."""
    found = devices(data)
    steps = data.get("steps") if isinstance(data.get("steps"), dict) else {}
    checks = []
    for step in HEAR_NAMES:
        entry = steps.get(step) if isinstance(steps.get(step), dict) else {}
        ran = entry.get("status") == "ran"
        why = "" if ran else text(entry.get("reason", ""), 300) or "It didn't run."
        checks.append(Check(f"recon.network.{step}", "ran" if ran else "failed", why))
    checks.append(
        Check(
            "recon.network.silent",
            "skipped",
            "Listening can't find them. Only a scan can: athena recon network scan.",
        )
    )
    findings = [_device_finding(d) for d in found]
    findings += iot.findings(found, called) + iot.shared_network(found, called)
    findings += known_exploited.findings(found, text(data.get("today", ""), 10))
    findings.append(_heard(data, found))
    return findings, checks


def _heard(data: dict, found: list[dict]) -> Finding:
    seconds, packets = _count(data.get("seconds")), _count(data.get("packets"))
    lines = [f"Saw: {len(found)} devices in {packets} announcements, over {seconds} seconds."]
    if outside := _count(data.get("outside")):
        lines.append(f"  {outside} more came from outside your range, and were dropped.")
    if data.get("stopped") == "flood":
        lines.append("  It stopped early, because far too many arrived.")
    if not packets:
        lines.append(
            "Means: nothing was heard at all. This machine's firewall or the Wi-Fi may hold "
            "announcements back, so this says nothing about what's there."
        )
    else:
        lines.append(
            "Means: these devices are on and talking. Others may be there and quiet, and many "
            "only announce themselves every few minutes."
        )
    lines.append(
        "Do: listen for longer with --seconds 600 to hear more. No device was contacted. This "
        "machine only told the router it wants these announcements (IGMP). Nothing was remembered."
    )
    return section.finding(
        "recon.network.heard",
        data.get("range", "network") or "network",
        "info",
        "certain",
        "Counted from the announcements that arrived.",
        f"{len(found)} {'device' if len(found) == 1 else 'devices'} heard without asking",
        "\n".join(lines),
    )


def _sent(data: dict) -> Finding:
    sent = data.get("sent") if isinstance(data.get("sent"), dict) else {}
    words = {
        "ping": "pings",
        "tcp": "connection attempts",
        "mdns": "mDNS queries",
        "ssdp": "SSDP searches",
        "wsd": "WS-Discovery probes",
        "netbios": "NetBIOS name queries",
        "http": "web requests",
        "soap": "read-only UPnP port-map questions",
        "ask": "questions to smart devices about what they are",
    }
    parts = [
        f"{int(n)} {words[k]}" for k, n in sent.items() if k in words and isinstance(n, int) and n
    ]
    total = sum(n for n in sent.values() if isinstance(n, int))
    refused = [text(r, 120) for r in _strings(data.get("refused"))][:5]
    lines = [
        f"Saw: Athena sent {', '.join(parts) or 'nothing'}, {total} in all, only to "
        f"{data.get('range', 'your range')} and its multicast groups, at most "
        f"{data.get('rate', RATE)} a second, in {data.get('seconds', 0)} seconds.",
    ]
    if refused:
        lines.append(
            "  It refused to contact these, because they're outside your scope: "
            + "; ".join(refused)
        )
    lines += [
        "Means: devices on your network saw these. Nothing was changed on any of them, and no "
        "password was tried.",
        "Do: nothing. Run it again later to see what's new.",
    ]
    return section.finding(
        "recon.network.sent",
        data.get("range", "network") or "network",
        "info",
        "certain",
        "Athena counted what it sent.",
        "What the scan sent",
        "\n".join(lines),
    )


# ---- Remembering devices. Pure: the tool reads and writes the file.

MEMORY_SCHEMA = "athena.recon-network/1"


def empty_memory() -> dict:
    return {"schema": MEMORY_SCHEMA, "ranges": {}}


def checked_memory(data: object, scope: list[str]) -> dict:
    """A memory file, with anything odd dropped, and only the ranges still in the scope."""
    memory = empty_memory()
    if not isinstance(data, dict) or data.get("schema") != MEMORY_SCHEMA:
        return memory
    ranges = data.get("ranges") if isinstance(data.get("ranges"), dict) else {}
    for network, entry in ranges.items():
        if network not in scope or not isinstance(entry, dict):
            continue
        kept = {}
        stored = entry.get("devices") if isinstance(entry.get("devices"), dict) else {}
        for mac, device in stored.items():
            if not isinstance(mac, str) or not _MAC.fullmatch(mac) or not isinstance(device, dict):
                continue
            kept[mac] = {
                "maker": text(device.get("maker", ""), 60),
                "names": [text(n, 60) for n in _strings(device.get("names"))][:5],
                "kind": device.get("kind") if device.get("kind") in KINDS else "unknown",
                "label": text(device.get("label", ""), 60),
                "first_seen": text(device.get("first_seen", ""), 30),
                "last_seen": text(device.get("last_seen", ""), 30),
                "scans": _count(device.get("scans")),
            }
            # Older files have no ports. They stay without them, so no port change is made up.
            if isinstance(device.get("ports"), list):
                kept[mac]["ports"] = _ports(device["ports"])
        memory["ranges"][network] = {
            "scans": _count(entry.get("scans")),
            "last_scan": text(entry.get("last_scan", ""), 30),
            "devices": kept,
        }
        if isinstance(entry.get("changes"), dict):
            memory["ranges"][network]["changes"] = _changes_in(entry["changes"])
    return memory


CHANGE_LIMIT = 500  # Per list in a saved change: about a whole /22 of devices, never a silent cut.


def _ports(value: list) -> list[int]:
    found = {p for p in value if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536}
    return sorted(found)[:30]


def _macs(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    found = [m for m in value if isinstance(m, str) and _MAC.fullmatch(m)]
    return list(dict.fromkeys(found))[:CHANGE_LIMIT]


def _changes_in(value: dict) -> dict:
    """A saved change, with anything odd dropped. Only hardware addresses, ports and kinds."""
    ports = value.get("ports") if isinstance(value.get("ports"), dict) else {}
    kinds = value.get("kinds") if isinstance(value.get("kinds"), dict) else {}
    kept_ports, kept_kinds = {}, {}
    for mac, change in list(ports.items())[:CHANGE_LIMIT]:
        if isinstance(mac, str) and _MAC.fullmatch(mac) and isinstance(change, dict):
            kept_ports[mac] = {
                "opened": _ports(change["opened"])
                if isinstance(change.get("opened"), list)
                else [],
                "closed": _ports(change["closed"])
                if isinstance(change.get("closed"), list)
                else [],
            }
    for mac, change in list(kinds.items())[:CHANGE_LIMIT]:
        if isinstance(mac, str) and _MAC.fullmatch(mac) and isinstance(change, dict):
            if change.get("from") in KINDS and change.get("to") in KINDS:
                kept_kinds[mac] = {"from": change["from"], "to": change["to"]}
    return {
        "at": text(value.get("at", ""), 30),
        "since": text(value.get("since", ""), 30),
        "new": _macs(value.get("new")),
        "not_seen": _macs(value.get("not_seen")),
        "ports": kept_ports,
        "kinds": kept_kinds,
    }


def compare(known: dict, found: list[dict]) -> dict:
    """What changed since the scan before, by hardware address. Pure: no clock is read.

    `known` is what memory held for the range before this scan. A device that didn't answer this
    time is "not seen this time", never gone: phones sleep and change their private addresses.
    Ports and kinds are compared only for a device memory already had. A kind only counts as
    changed when both the old and new guesses name a kind, so "unknown" is never a change.
    """
    now = {d["mac"]: d for d in found if d["mac"]}
    ports, kinds = {}, {}
    for mac, device in now.items():
        old = known.get(mac)
        if not isinstance(old, dict):
            continue
        if isinstance(old.get("ports"), list):
            before, after = set(_ports(old["ports"])), set(device["ports"])
            if before != after:
                ports[mac] = {
                    "opened": sorted(after - before)[:30],
                    "closed": sorted(before - after)[:30],
                }
        was, is_now = old.get("kind"), device["kind"]
        if was in KINDS and is_now in KINDS and "unknown" not in (was, is_now) and was != is_now:
            kinds[mac] = {"from": was, "to": is_now}
    return {
        "new": [mac for mac in now if mac not in known][:CHANGE_LIMIT],
        "not_seen": [mac for mac in known if mac not in now][:CHANGE_LIMIT],
        "ports": dict(list(ports.items())[:CHANGE_LIMIT]),
        "kinds": dict(list(kinds.items())[:CHANGE_LIMIT]),
    }


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def remember(
    memory: dict, network: str, found: list[dict], now: str, changes: dict | None = None
) -> dict:
    """Memory after one finished scan. Keeps only what the plan lists: no address, no SSID.

    `changes` is `compare` against what was remembered before. It's kept with the scan it came
    from, so `athena recon network changes` can read it later. A first scan has none.
    """
    entry = memory["ranges"].setdefault(network, {"scans": 0, "last_scan": "", "devices": {}})
    if changes is not None:
        entry["changes"] = {**changes, "at": now, "since": entry["last_scan"]}
    entry["scans"] += 1
    entry["last_scan"] = now
    for device in found:
        mac = device.get("mac")
        if not mac:
            continue
        old = entry["devices"].get(mac, {})
        entry["devices"][mac] = {
            "maker": device.get("maker", "") or old.get("maker", ""),
            "names": _readable_first([*device.get("names", []), *old.get("names", [])])[:5],
            "kind": device.get("kind", "unknown"),
            "label": old.get("label", ""),
            "first_seen": old.get("first_seen") or now,
            "last_seen": now,
            "scans": old.get("scans", 0) + 1,
            "ports": _ports(device.get("ports", [])),
        }
    return memory


def label(memory: dict, mac: str, name: str) -> int:
    """Name a remembered device in every range it's in. Returns how many entries changed."""
    clean_name = text(name, 60)
    changed = 0
    for entry in memory["ranges"].values():
        if mac in entry["devices"]:
            entry["devices"][mac]["label"] = clean_name
            changed += 1
    return changed


def forget(memory: dict, target: str) -> int:
    """Drop one device (by hardware address) or one range. Returns how many were dropped."""
    if target in memory["ranges"]:
        return len(memory["ranges"].pop(target)["devices"]) or 1
    dropped = 0
    for entry in memory["ranges"].values():
        if entry["devices"].pop(target, None) is not None:
            dropped += 1
    return dropped


def normal_mac(value: str) -> str:
    mac = value.strip().casefold().replace("-", ":")
    return mac if _MAC.fullmatch(mac) else ""


# ---- A map's data. Pure.

GRAPH_SCHEMA = "athena.recon-network-graph/1"


def graph(data: dict) -> dict:
    """Nodes and edges for a map of the network: this machine, the router and each device.

    Same data as `judge` takes. Every node has `id`, `role` ("this machine", "router" or
    "device"), `kind`, `label` and `address`. Device and router nodes add `mac`, `maker`,
    `confidence`, `services`, `ports`, `new` and `own_label` (the person's own name for it, or
    ""). Edges join this machine to the router, and the
    router to every device, since on a home network everything goes through it. Without a router
    found, devices join this machine directly.
    """
    found = devices(data)
    own = list(_strings(data.get("self")))[:1]
    nodes = [
        {
            "id": "self",
            "role": "this machine",
            "kind": "computer",
            "label": "This machine",
            "address": own[0] if own else "",
        }
    ]
    edges = []
    hub = "self"
    for device in found:
        node_id = f"device:{device['address']}"
        role = "router" if device["gateway"] else "device"
        nodes.append(
            {
                "id": node_id,
                "role": role,
                "kind": device["kind"],
                "what": device["what"],
                "confidence": device["confidence"],
                "label": shown_name(device),
                "own_label": device["label"],
                "address": device["address"],
                "mac": device["mac"],
                "maker": device["maker"],
                "services": device["services"],
                "ports": device["ports"],
                "new": device["new"],
            }
        )
        if role == "router":
            hub = node_id
    if hub != "self":
        edges.append({"from": "self", "to": hub, "kind": "gateway"})
    for node in nodes[1:]:
        if node["id"] != hub:
            edges.append({"from": hub, "to": node["id"], "kind": "same network"})
    return {"schema": GRAPH_SCHEMA, "range": data.get("range", ""), "nodes": nodes, "edges": edges}


def graph_from_memory(network: str, entry: dict, names: bool = False) -> dict:
    """The same shape as `graph`, from what earlier scans remembered. Sends nothing.

    Memory keeps no address, port or service, so those are empty, and `address` is "". `label`
    is the person's own name for a device, else the name the device gave only when `names` is
    asked for, else its kind. `seen` is how many scans found it. The router is the remembered
    device of kind router, when there's exactly one.
    """
    stored = entry.get("devices") if isinstance(entry, dict) else None
    stored = stored if isinstance(stored, dict) else {}
    order = list(KINDS)
    rows = sorted(
        ((mac, d) for mac, d in stored.items() if isinstance(d, dict) and d.get("kind") in KINDS),
        key=lambda pair: (order.index(pair[1]["kind"]), pair[0]),
    )
    routers = [mac for mac, device in rows if device["kind"] == "router"]
    hub_mac = routers[0] if len(routers) == 1 else ""
    nodes = [{"id": "self", "role": "this machine", "kind": "computer", "label": "This machine"}]
    hub = "self"
    for number, (mac, device) in enumerate(rows, start=1):
        node_id = f"memory:{number}"
        own = text(device.get("label", ""), 60)
        given = _strings(device.get("names"))
        given_name = text(given[0], 60) if given else ""
        role = "router" if mac == hub_mac else "device"
        nodes.append(
            {
                "id": node_id,
                "role": role,
                "kind": device["kind"],
                "confidence": "remembered",
                "label": own or (given_name if names else "") or KINDS[device["kind"]][0],
                "own_label": own,
                "address": "",
                "mac": mac,
                "maker": text(device.get("maker", ""), 60),
                "services": [],
                "ports": [],
                "new": False,
                "seen": _count(device.get("scans")),
                "last_seen": text(device.get("last_seen", ""), 30)[:10],
            }
        )
        if role == "router":
            hub = node_id
    edges = [{"from": "self", "to": hub, "kind": "gateway"}] if hub != "self" else []
    edges += [
        {"from": hub, "to": node["id"], "kind": "same network"}
        for node in nodes[1:]
        if node["id"] != hub
    ]
    entry = entry if isinstance(entry, dict) else {}
    return {
        "schema": GRAPH_SCHEMA,
        "range": network,
        "nodes": nodes,
        "edges": edges,
        "from_memory": True,
        "scans": _count(entry.get("scans")),
        "last_scan": text(entry.get("last_scan", ""), 30)[:10],
    }
