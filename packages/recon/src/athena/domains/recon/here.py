"""Here: what this machine can tell about the network it's on, from what it already knows.

It sends nothing. The one exception is `--outside`, which walks the connection to the internet
and is judged in `outside.py`; it's off unless asked. `collect` runs only fixed, read-only commands
through `safety.probe`: the routes in every table, the links, this machine's own addresses, the
neighbour table (what the kernel already holds, with nothing pinged), listening sockets, DNS
settings, firewalld's state, and the Wi-Fi list from its cache (`--rescan no`). Nothing is
resolved, scanned or pinged, and no device is contacted.

**What's kept.** Only what a finding needs. No address of a device and no network name:
- routes: the kind of route and its prefix length, the kind of address and device, and whether it
  goes through a router. Never the prefix itself.
- the default router's IP address, which text names, as `connections` names the router.
- how many other IPv4 addresses share the router's hardware address. That hardware address is
  read, compared and dropped inside `assemble`. It's never stored, hashed or shown.
- the security of the Wi-Fi in use. Never its name or hardware address.
- listeners: protocol, port, what kind of address they're bound to, and the unit's name.

`judge` and `card` are pure. Rule ids are `recon.here.*`. Anything read that couldn't be read is a
check that says `failed`, `skipped` or `unsupported`, never a fine result.
"""

import ipaddress
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from athena.contract import SEVERITY_ORDER, Action, Check, Finding
from athena.core import parsing
from athena.core.sanitize import sanitize
from athena.domains.recon import connections, network, outside, radio, section
from athena.safety import probe

NAME = "here"
TITLE = "Here"
SYS_ROOT = Path("/sys")
COMMANDS = {
    "routes4": ("ip", "-j", "route", "show", "table", "all"),
    "routes6": ("ip", "-j", "-6", "route", "show", "table", "all"),
    "links": connections.COMMANDS["links"],
    "addresses": network.ADDRESSES,
    "neighbours": network.NEIGHBOURS,
    "listeners": ("ss", "-H", "-tulne"),
    "firewall_state": connections.COMMANDS["firewall_state"],
    "firewall_services": connections.COMMANDS["firewall_services"],
    "firewall_ports": connections.COMMANDS["firewall_ports"],
    "dns": connections.COMMANDS["dns"],
    "wifi": radio.WIFI_LIST,
}
_PRIVATE = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_CARRIER = ipaddress.ip_network("100.64.0.0/10")
_DEFAULTS = frozenset({"default", "0.0.0.0/0", "::/0"})
_SECURITY = re.compile(r"[A-Za-z0-9./ -]{0,40}")
_RESOLVED_LINK = re.compile(r"Link \d+ \(([^()]{1,20})\)")
# What a VPN's routes must cover to carry everything. Many, OpenVPN included, add two halves
# instead of replacing the default route. 2000::/3 is all of the public IPv6 internet.
_EVERYTHING = {4: ipaddress.ip_network("0.0.0.0/0"), 6: ipaddress.ip_network("2000::/3")}
_SHOWN = 12  # Listeners named in one finding, at most.
_EXPOSED = frozenset({"everywhere", "lan", "public"})
_NO_NETWORK = "No default route"
_WORDS = {**connections.PLACES, "vpn": "the VPN"}


# ---- Reading. Only the fixed commands above, through safety.probe.


def collect(run=None, sys_root=None, outside_walk=None) -> dict:
    """Read the routes, links, addresses, neighbours, listeners, DNS, firewall and Wi-Fi cache.

    `outside_walk` is only given with `--outside`. It's called with what was read here, and sends
    the walk's requests (see `tools/recon/outside_net.py`). Nothing is sent without it.
    """
    run = run or probe.run
    names = tuple(COMMANDS)
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(run, [COMMANDS[name] for name in names]))
    outputs = {}
    for name, result in zip(names, results, strict=True):
        # firewalld says "not running" on stdout with a non-zero exit, so its text is kept anyway.
        keep = result.ok or name == "firewall_state"
        outputs[name] = {"stdout": result.stdout if keep else "", "failure": result.failure}
    data = assemble(outputs, sys_root or SYS_ROOT)
    if outside_walk is not None:
        data["outside"] = outside_walk(data)
    return data


def assemble(outputs: dict[str, dict], sys_root: Path = SYS_ROOT) -> dict:
    """Turn probe outputs into this section's snapshot. Tests call this with made-up outputs."""
    links = connections._links(outputs["links"])
    vpn = {link["name"] for link in links["vpn"]}
    addresses = outputs["addresses"]
    found = network.interfaces(addresses["stdout"]) if not addresses["failure"] else []
    own = _own(found, vpn)
    v4 = _routes(outputs["routes4"], 4, vpn)
    v6 = _routes(outputs["routes6"], 6, vpn)
    gateways = {item["gateway"] for item in v4["items"] if item["gateway"]}
    dns = _dns(outputs["dns"], gateways, _prefixes(found), vpn)
    return {
        "routes": {"v4": v4, "v6": v6},
        "links": links,
        "interfaces": _interfaces(found, addresses["failure"], vpn, sys_root),
        "listeners": _listeners(outputs["listeners"], own),
        "firewall": connections._firewall(outputs),
        "dns": dns,
        "gateway": _gateway(v4, outputs["neighbours"]),
        "wifi": _wifi(outputs["wifi"]),
    }


def _network_class(net) -> str:
    if net.is_multicast:
        return "multicast"
    if net.is_link_local:
        return "link-local"
    if any(net.version == private.version and net.subnet_of(private) for private in _PRIVATE):
        return "private"
    if net.version == 4 and net.subnet_of(_CARRIER):
        return "carrier"
    return "public"


def _address_kind(text: str) -> str:
    """What kind of address this is. Its value is never kept, only this word."""
    try:
        address = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return ""
    if address.is_loopback or address.is_unspecified:
        return ""
    if address.is_link_local:
        return "link-local"
    if address.version == 4 and address in _CARRIER:
        return "carrier"
    if any(address.version == net.version and address in net for net in _PRIVATE):
        return "private"
    return "public"


def _device_kind(device: str, vpn: set[str]) -> str:
    if not device:
        return ""
    if device in vpn:
        return "vpn"
    if device == "lo":
        return "loopback"
    return "bridge" if network.BRIDGES.fullmatch(device) else "physical"


def _route(route: dict, family: int, vpn: set[str]) -> dict | None:
    """One route as this section keeps it. Local, broadcast and blackhole routes are left out."""
    dst = route.get("dst")
    if not isinstance(dst, str) or str(route.get("type", "unicast")) != "unicast":
        return None
    device = route.get("dev") if isinstance(route.get("dev"), str) else ""
    device = device if connections._DEVICE.fullmatch(device) else ""
    gateway = route.get("gateway")
    via = isinstance(gateway, str) and gateway != ""
    if dst in _DEFAULTS:
        kind, net_class, prefixlen = "default", "default", 0
    else:
        try:
            net = ipaddress.ip_network(
                dst if "/" in dst else f"{dst}/{32 if family == 4 else 128}", strict=False
            )
        except ValueError:
            return None
        if net.version != family:
            return None
        kind = "host" if net.prefixlen == net.max_prefixlen else "prefix"
        net_class, prefixlen = _network_class(net), net.prefixlen
    router = ""
    if kind == "default" and family == 4 and via:
        try:
            router = str(ipaddress.ip_address(gateway))
        except ValueError:
            router = ""
    return {
        "family": family,
        "kind": kind,
        "class": net_class,
        "prefixlen": prefixlen,
        "dev": device,
        "device": _device_kind(device, vpn),
        "via": via,
        "proto": sanitize(str(route.get("protocol", "")))[:20],
        "gateway": router,
    }


def _routes(source: dict, family: int, vpn: set[str]) -> dict:
    if source["failure"]:
        return {"failure": source["failure"], "items": []}
    data = parsing.json_or(source["stdout"], None)
    if not isinstance(data, list):
        return {"failure": "unreadable", "items": []}
    items = []
    for route in data:
        found = _route(route, family, vpn) if isinstance(route, dict) else None
        if found:
            items.append(found)
    return {"failure": "", "items": items + _halves(data, items, family, vpn)}


def _halves(data: list, items: list[dict], family: int, vpn: set[str]) -> list[dict]:
    """A default route for each VPN link whose routes together cover the whole internet."""
    nets: dict[str, list] = {}
    for route in data:
        found = _route(route, family, vpn) if isinstance(route, dict) else None
        if found and found["kind"] == "prefix" and found["device"] == "vpn":
            net = ipaddress.ip_network(route["dst"], strict=False)
            nets.setdefault(found["dev"], []).append(net)
    had = {item["dev"] for item in items if item["kind"] == "default"}
    return [
        {
            "family": family,
            "kind": "default",
            "class": "default",
            "prefixlen": 0,
            "dev": device,
            "device": "vpn",
            "via": False,
            "proto": "",
            "gateway": "",
        }
        for device, routes in nets.items()
        if device not in had
        and any(_EVERYTHING[family].subnet_of(net) for net in ipaddress.collapse_addresses(routes))
    ]


def _own(found: list[dict], vpn: set[str]) -> dict[str, tuple[str, str]]:
    """This machine's own addresses, each with its interface's kind and its kind of address.

    In memory only, so a listener can be told apart as LAN, tunnel or public. Never saved.
    """
    own = {}
    for iface in found:
        kind = _device_kind(iface["name"], vpn)
        for address in iface["addresses"]:
            try:
                key = str(ipaddress.ip_address(address))
            except ValueError:
                continue
            own[key] = (kind, _address_kind(address))
    return own


def _prefixes(found: list[dict]) -> set:
    """This machine's own IPv6 /64s, so a neighbour in one counts as local, as in `connections`."""
    prefixes = set()
    for iface in found:
        for address in iface["addresses"]:
            parsed = ipaddress.ip_address(address) if _parses(address) else None
            if parsed and parsed.version == 6 and not (parsed.is_loopback or parsed.is_link_local):
                prefixes.add(ipaddress.ip_network(f"{parsed}/64", strict=False))
    return prefixes


def _parses(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _kinds(addresses: list[str], family: int) -> list[str]:
    found = {_address_kind(a) for a in addresses if _parses(a) and _version(a) == family}
    return sorted(found - {""})


def _version(text: str) -> int:
    return ipaddress.ip_address(text).version


def _interfaces(found: list[dict], failure: str, vpn: set[str], sys_root: Path) -> dict:
    if failure:
        return {"failure": failure, "items": []}
    items = []
    for iface in found:
        name = iface["name"]
        kind = _device_kind(name, vpn)
        if kind == "vpn":
            how = "VPN"
        elif kind == "physical" and connections._is_usb(name, sys_root):
            how = "USB"
        elif name.startswith("wl"):
            how = "Wi-Fi"
        elif name.startswith(("en", "eth")):
            how = "wired"
        else:
            how = "other"
        items.append(
            {
                "name": name,
                "kind": kind,
                "how": how,
                "up": bool(iface["up"]),
                "v4": _kinds(iface["addresses"], 4),
                "v6": _kinds(iface["addresses"], 6),
            }
        )
    return {"failure": "", "items": items}


def _bind(host: str, own: dict[str, tuple[str, str]]) -> str:
    if parsing.every_address(host):
        return "everywhere"
    try:
        address = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return "other"
    if address.is_loopback:
        return "loopback"
    found = own.get(str(address))
    if found:
        kind, address_kind = found
        if kind == "vpn":
            return "tunnel"
        if kind == "bridge":
            return "bridge"
        return "lan" if address_kind == "private" else "public"
    return "lan" if address.is_link_local else "other"


def _listeners(source: dict, own: dict[str, tuple[str, str]]) -> dict:
    if source["failure"]:
        return {"failure": source["failure"], "items": []}
    found: set[tuple[str, int, str, str]] = set()
    for item in parsing.ss_sockets(source["stdout"]):
        host, _device, port = item["local"]
        if not port.isdecimal():
            continue
        number = int(port)
        if item["proto"] == "tcp" and item["state"] != "LISTEN":
            continue
        if item["proto"] == "udp" and (
            item["state"] != "UNCONN" or number >= connections.EPHEMERAL
        ):
            continue
        label = connections.label({"program": "", "unit": item["unit"]})
        found.add((item["proto"], number, _bind(host, own), sanitize(label)[:60]))
    items = [
        {"proto": proto, "port": port, "bind": bind, "label": label}
        for proto, port, bind, label in sorted(found)
    ]
    return {"failure": "", "items": items}


def _dns(source: dict, gateways: set[str], prefixes: set, vpn: set[str]) -> dict:
    if source["failure"]:
        return {"failure": source["failure"], "links": []}
    links = []
    for block in connections._resolved_blocks(source["stdout"]):
        name = block["name"]
        if name == "Global":
            device = "global"
        else:
            match = _RESOLVED_LINK.fullmatch(name)
            if not match or not connections._DEVICE.fullmatch(match[1]):
                continue
            device = match[1]
        # A server on a VPN link is the VPN's own resolver, even when its address is CGNAT space.
        servers = [
            "vpn"
            if device in vpn
            else connections._server(address, gateways, prefixes, None)["place"]
            for address in block.get("DNS Servers", "").split()
        ]
        current = block.get("Current DNS Server", "")
        links.append(
            {
                "link": device,
                "vpn": device in vpn,
                "default": block.get("Default Route", "") == "yes",
                "servers": servers,
                "current": _place_or_vpn(current, device, vpn, gateways, prefixes),
            }
        )
    return {"failure": "", "links": links}


def _place_or_vpn(address: str, device: str, vpn: set[str], gateways, prefixes) -> str:
    if not address:
        return ""
    if device in vpn:
        return "vpn"
    return connections._server(address, gateways, prefixes, None)["place"]


def _gateway(v4: dict, neighbours: dict) -> dict:
    """The router's IPv4 hardware address, checked against other IPv4 addresses. It isn't kept."""
    empty = {"ip": "", "dev": "", "seen": False, "shared": 0}
    if v4["failure"]:
        return {"failure": f"routes: {v4['failure']}", **empty}
    if neighbours["failure"]:
        return {"failure": neighbours["failure"], **empty}
    route = next(
        (
            r
            for r in v4["items"]
            if r["kind"] == "default" and r["device"] == "physical" and r["gateway"]
        ),
        None,
    )
    if route is None:
        return {"failure": "", "ip": "", "dev": "", "seen": False, "shared": 0}
    data = parsing.json_or(neighbours["stdout"], None)
    if not isinstance(data, list):
        return {"failure": "unreadable", "ip": "", "dev": "", "seen": False, "shared": 0}
    router = route["gateway"]
    table = network.neighbours_in(neighbours["stdout"], "0.0.0.0/0")
    entry = table.get(router, {})
    shared = 0
    if network.present(entry):
        shared = sum(
            1
            for address, other in table.items()
            if address != router and network.present(other) and other["mac"] == entry["mac"]
        )
    return {
        "failure": "",
        "ip": router,
        "dev": route["dev"],
        "seen": network.present(entry),
        "shared": shared,
    }


def _wifi(source: dict) -> dict:
    if source["failure"]:
        return {"failure": source["failure"], "connected": False, "security": ""}
    for line in source["stdout"].splitlines():
        fields = parsing.nmcli_fields(line)
        if len(fields) == 7 and fields[0].strip() == "*":
            security = fields[3].strip()
            return {
                "failure": "",
                "connected": True,
                "security": security if _SECURITY.fullmatch(security) else "unknown",
            }
    return {"failure": "", "connected": False, "security": ""}


# ---- Judging. Pure: the same snapshot always gives the same findings.


def _check(part: str, status: str, reason: str = "") -> Check:
    return Check(section.check_id(NAME, part), status, reason)


def _dicts(value: object) -> list[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _part(data: object, key: str) -> dict:
    value = data.get(key) if isinstance(data, dict) else None
    return value if isinstance(value, dict) else {}


def _items(part: dict) -> list[dict]:
    return _dicts(part.get("items"))


def _unread(part: dict) -> str:
    """Why a part wasn't read, or "" if it was. A part that was read has keys and no failure."""
    if part.get("failure"):
        return str(part["failure"])
    return "" if part else "not read"


def _names(links: list[dict]) -> str:
    return ", ".join(f"{link['name']} ({link['kind']})" for link in links)


def _tunnel_default(items: list[dict], active: set[str]) -> bool:
    """Does this family's default route go through a tunnel that's up?"""
    return any(
        item["kind"] == "default" and item["device"] == "vpn" and item["dev"] in active
        for item in items
    )


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    routes = _part(data, "routes")
    v4_part, v6_part = _part(routes, "v4"), _part(routes, "v6")
    v4, v6 = _items(v4_part), _items(v6_part)
    vpn_links = _dicts(_part(data, "links").get("vpn"))
    active = {
        link["name"] for link in vpn_links if link.get("up") and isinstance(link.get("name"), str)
    }
    checks: list[Check] = []
    findings: list[Finding] = []
    v4_reason, v6_reason = _unread(v4_part), _unread(v6_part)
    findings.append(_facts(data, v4, v6, vpn_links, active, v4_reason or v6_reason))
    findings += _bypass(v4, v6, active, checks, v4_reason, v6_reason)
    findings += _ipv6(v4, v6, v6_part, active, checks, v4_reason)
    findings += _dns_findings(_part(data, "dns"), active, v4, v6, checks)
    findings += _listener_findings(_part(data, "listeners"), _part(data, "firewall"), checks)
    findings += _gateway_findings(_part(data, "gateway"), checks)
    findings += _wifi_findings(_part(data, "wifi"), checks)
    # Only with `--outside`: judged from this machine's routes above, and the walk's answers.
    if isinstance(data.get("outside"), dict):
        found, ran = outside.judge(data, data["outside"])
        findings += found
        checks += ran
    return findings, checks


def _tunnel_words(v4: list[dict], vpn_links: list[dict], active: set[str]) -> str:
    down = [link for link in vpn_links if not link.get("up")]
    up = _names([link for link in vpn_links if link.get("name") in active])
    if _tunnel_default(v4, active):
        return f"Tunnel: full tunnel, all IPv4 goes through {up}."
    if active:
        return f"Tunnel: split tunnel. {up} is up, but IPv4's default route doesn't use it."
    if down:
        return f"Tunnel: {_names(down)} exists but is down."
    return "Tunnel: no VPN or tunnel is up."


_ADDRESS_MEANING = {
    "private": "private, so a router shares it with others (NAT).",
    "carrier": "shared carrier space (CGNAT): your provider shares one public address among many.",
    "public": "public: other machines on the internet can reach it, if nothing blocks them.",
    "link-local": "link-local only: it works on this link alone, with no network address.",
}


def _facts(
    data: dict, v4: list[dict], v6: list[dict], vpn_links: list[dict], active: set[str], unread: str
):
    routes = [r for r in v4 + v6 if r["kind"] == "default" and r["device"] in ("physical", "vpn")]
    interfaces = {item.get("name"): item for item in _items(_part(data, "interfaces"))}
    tunnel = _tunnel_words(v4, vpn_links, active)
    if not routes and unread:
        return section.finding(
            "recon.here.facts",
            "facts",
            "info",
            "possible",
            "Read from ip route table all: the routes couldn't be read.",
            "Athena couldn't read this machine's routes",
            f"Saw: the routes couldn't be read ({unread}), so Athena can't say where traffic "
            "goes.\n"
            f"{tunnel}\n"
            "Means: nothing in this report about the route is a fine result.\n"
            "Do: check with: ip -j route show table all",
            external=True,
        )
    if not routes:
        return section.finding(
            "recon.here.facts",
            "facts",
            "info",
            "certain",
            "Read from ip route table all and ip link.",
            _NO_NETWORK,
            "Saw: no default route, IPv4 or IPv6, in any routing table.\n"
            f"{tunnel}\n"
            "Means: nothing here is sending to the internet by a route Athena can see.\n"
            "Do: nothing from this check. Check your connection with `ip route show table all`.",
            external=True,
        )
    # A VPN that's up carries the traffic, even when the old default is still listed.
    first = next((r for r in routes if r["dev"] in active), routes[0])
    device = first["dev"]
    iface = interfaces.get(device, {})
    how = sanitize(str(iface.get("how", "other")))
    if first["device"] == "vpn":
        title = f"Your default route goes out the VPN, {device}"
    else:
        title = f"Your default route goes out {device} ({how})"
    kinds = iface.get("v4") or iface.get("v6") or []
    address = (
        "; ".join(_ADDRESS_MEANING.get(kind, kind) for kind in kinds[:2])
        if kinds
        else "Athena couldn't read this interface's address."
    )
    return section.finding(
        "recon.here.facts",
        "facts",
        "info",
        "certain",
        "Read from ip route table all, ip link and ip addr. No address is kept.",
        title,
        f"Saw: the default route goes out {device}, {how}. Its address is {address}\n"
        f"{tunnel}\n"
        "Means: this shows the shape of your connection, not whether it's safe. The other checks "
        "say what they found.\n"
        "Do: nothing from this check.",
        external=True,
    )


_BYPASS_CLASSES = ("public", "carrier", "private")


def _bypass(
    v4: list[dict],
    v6: list[dict],
    active: set[str],
    checks: list[Check],
    v4_reason: str,
    v6_reason: str,
) -> list[Finding]:
    """Routes more specific than the tunnel's default, out of a physical link, via a router."""
    found: list[dict] = []
    hosts = 0
    full = False
    for items, reason in ((v4, v4_reason), (v6, v6_reason)):
        if reason or not _tunnel_default(items, active):
            continue
        full = True
        found += [
            item
            for item in items
            if item["kind"] == "prefix"
            and item["device"] == "physical"
            and item["via"]
            and item["class"] in _BYPASS_CLASSES
        ]
        # One such address is normal: the VPN's own server. More could be anyone's.
        single = [
            item
            for item in items
            if item["kind"] == "host"
            and item["device"] == "physical"
            and item["via"]
            and item["class"] in ("public", "carrier")
        ]
        hosts += len(single)
        found += single if len(single) > 1 else []
    unread = [name for name, reason in (("IPv4", v4_reason), ("IPv6", v6_reason)) if reason]
    if unread:
        checks.append(
            _check(
                "routes",
                "failed",
                f"Athena couldn't read {' or '.join(unread)} routes, so it can't tell if any "
                "skip the VPN.",
            )
        )
        return []
    if not full:
        checks.append(
            _check(
                "routes",
                "ran",
                "No full-tunnel VPN is up, so there's no tunnel default to bypass.",
            )
        )
        return []
    one = "One address skips the VPN. That's normal for the VPN's own server."
    checks.append(_check("routes", "ran", one if hosts == 1 else ""))
    if not found:
        return []
    by_device = Counter(item["dev"] or "unnamed" for item in found)
    devices = ", ".join(sorted(by_device))
    public = any(item["class"] == "public" for item in found)
    protos = sorted({item["proto"] for item in found if item["proto"]})
    added = f" They were added by {', '.join(protos)}." if protos else ""
    return [
        section.finding(
            "recon.here.tunnel_bypass",
            "routes",
            "high" if public else "medium",
            "possible",
            "Read from ip route table all: a route more specific than the VPN's default, out of a "
            "physical link, through a router.",
            "Some routes may send traffic outside the VPN",
            f"Saw: {_plural(len(found), 'route')} out of {devices} are more specific than "
            f"the VPN's default route, and go through a router.{added}\n"
            "Means: traffic to those addresses may skip the VPN and go straight to that router. A "
            "hostile DHCP server can add such routes (DHCP option 121, the TunnelVision attack). A "
            "static route you added, or a VPN with several servers, can look the same, and Athena "
            "can't tell which.\n"
            "Do: if you didn't add these, reconnect to that network, or ask whoever runs it. Then "
            "check with the command below.",
            Action(
                "check",
                "See every route and its table",
                ("ip", "-j", "route", "show", "table", "all"),
            ),
            Action(
                "dhcp",
                "Ignore routes from DHCP on that connection",
                ("nmcli", "connection", "modify", "CONNECTION", "ipv4.ignore-auto-routes", "yes"),
                "system_change",
                undo=(
                    "nmcli",
                    "connection",
                    "modify",
                    "CONNECTION",
                    "ipv4.ignore-auto-routes",
                    "no",
                ),
            ),
            external=True,
        )
    ]


def _ipv6(
    v4: list[dict],
    v6: list[dict],
    v6_part: dict,
    active: set[str],
    checks: list[Check],
    v4_reason: str,
) -> list[Finding]:
    reason = _unread(v6_part)
    if reason:
        checks.append(
            _check(
                "ipv6",
                "failed",
                f"Athena couldn't read IPv6 routes ({reason}), so it can't tell if IPv6 skips the "
                "VPN.",
            )
        )
        return []
    if v4_reason:
        checks.append(
            _check(
                "ipv6",
                "failed",
                f"IPv4 routes couldn't be read ({v4_reason}), so it can't tell if IPv6 skips the "
                "VPN.",
            )
        )
        return []
    checks.append(_check("ipv6", "ran"))
    if not _tunnel_default(v4, active):
        return []
    outside = [r for r in v6 if r["kind"] == "default" and r["device"] == "physical"]
    inside = [
        r for r in v6 if r["kind"] == "default" and r["device"] == "vpn" and r["dev"] in active
    ]
    if not outside or inside:
        return []
    devices = ", ".join(sorted({r["dev"] for r in outside if r["dev"]}) or ["a physical link"])
    learned = any(r["proto"] == "ra" for r in outside)
    how = " (learned from router advertisements)" if learned else ""
    return [
        section.finding(
            "recon.here.ipv6_leak",
            "ipv6",
            "high",
            "likely",
            "Read from ip -6 route table all: IPv4's default goes through the VPN, IPv6's doesn't.",
            "IPv6 traffic skips the VPN",
            f"Saw: IPv4 goes through the VPN, but IPv6's default route goes out {devices}{how}.\n"
            "Means: sites reachable over IPv6, which includes most big ones, see your real "
            "address, "
            "and your network can see where you go. This is a common leak.\n"
            "Do: turn on IPv6 in the VPN's settings if it offers that. If not, turn IPv6 off on "
            "the "
            "connection while the VPN is on.",
            Action(
                "check", "See the IPv6 routes", ("ip", "-j", "-6", "route", "show", "table", "all")
            ),
            Action(
                "off",
                "Turn IPv6 off on that connection",
                ("nmcli", "connection", "modify", "CONNECTION", "ipv6.method", "disabled"),
                "system_change",
                undo=("nmcli", "connection", "modify", "CONNECTION", "ipv6.method", "auto"),
            ),
            external=True,
        )
    ]


def _dns_findings(dns: dict, active: set[str], v4: list[dict], v6: list[dict], checks: list[Check]):
    reason = _unread(dns)
    if reason:
        status = "unsupported" if reason == "missing_program" else "failed"
        text = (
            "resolvectl isn't installed, so DNS servers weren't read."
            if status == "unsupported"
            else f"`resolvectl status` couldn't be read ({reason}), so DNS wasn't checked."
        )
        checks.append(_check("dns", status, text))
        return []
    links = [link for link in _dicts(dns.get("links")) if isinstance(link.get("servers"), list)]
    used = sorted({place for link in links for place in link["servers"]})
    if not used:
        checks.append(
            _check(
                "dns", "skipped", "resolvectl lists no DNS servers, so there's nothing to place."
            )
        )
        return []
    checks.append(_check("dns", "ran"))
    lines = []
    for link in links:
        if not link["servers"]:
            continue
        where = ", ".join(sorted({_WORDS.get(p, p) for p in link["servers"]}))
        tag = " (VPN)" if link["vpn"] else ""
        lines.append(f"  {link['link']}{tag}: {where}{' (the default)' if link['default'] else ''}")
    tunnel = _tunnel_default(v4, active) or _tunnel_default(v6, active)
    findings = [
        section.finding(
            "recon.here.dns",
            "dns",
            "info",
            "certain",
            "Read from resolvectl status.",
            "Name lookups go to " + ", ".join(sorted({_WORDS.get(p, p) for p in used})),
            "Saw: each link's DNS servers:\n" + "\n".join(lines) + "\n"
            "Means: whoever runs each server sees every name looked up through it, like each site "
            "you visit. At home that's you and your provider. On someone else's network, it's "
            "them.\n"
            "Do: nothing, if you chose these. Check with the command below.",
            Action("check", "See your DNS servers", ("resolvectl", "dns")),
            external=True,
        )
    ]
    vpn_default = any(link["vpn"] and link["default"] for link in links)
    leaking = [
        link
        for link in links
        if not link["vpn"]
        and link["servers"]
        and (link["default"] or (link["link"] == "global" and not vpn_default))
    ]
    if tunnel and leaking:
        names = ", ".join(sorted({link["link"] for link in leaking}))
        likely = any(link["default"] and not link["vpn"] for link in leaking)
        findings.append(
            section.finding(
                "recon.here.dns_leak",
                "dns-leak",
                "medium",
                "likely" if likely else "possible",
                "Read from resolvectl status and the routes: the VPN has a default route, and a "
                "DNS server is set on a link outside it.",
                "Name lookups may skip the VPN",
                f"Saw: the VPN carries traffic, but the default DNS settings are on {names}, which "
                "isn't the VPN.\n"
                "Means: those lookups leave by your normal connection, so whoever runs that server "
                "sees the names you look up, even while the VPN is on.\n"
                "Do: set the VPN's DNS servers as the default in its settings, or turn on DNS over "
                "TLS with a provider you trust.",
                Action("check", "See your DNS servers", ("resolvectl", "dns")),
                external=True,
            )
        )
    return findings


# Where a machine waits for its own address to be given (RFC 2131 and RFC 8415). Not a service.
_DHCP_CLIENT = frozenset({("udp", 68), ("udp", 546)})


def _listener_findings(listeners: dict, firewall: dict, checks: list[Check]) -> list[Finding]:
    reason = _unread(listeners)
    if reason:
        checks.append(_check("listeners", "failed", f"`ss -H -tulne` gave nothing ({reason})."))
        return []
    checks.append(_check("listeners", "ran"))
    state = firewall.get("state") if firewall.get("state") in ("on", "off") else "unknown"
    why = str(firewall.get("reason", ""))[:120]
    if state == "unknown":
        checks.append(
            _check(
                "firewall",
                "skipped",
                f"Athena reads only firewalld ({why or 'no answer'}), so it can't say whether a "
                "firewall stops other machines reaching these. Check with: sudo nft list ruleset",
            )
        )
    else:
        checks.append(_check("firewall", "ran"))
    items = _items(listeners)
    exposed = [
        item
        for item in items
        if item.get("bind") in _EXPOSED and (item["proto"], item["port"]) not in _DHCP_CLIENT
    ]
    if not exposed:
        loopback = sum(1 for item in items if item.get("bind") == "loopback")
        tunnel = sum(1 for item in items if item.get("bind") == "tunnel")
        return [
            section.finding(
                "recon.here.listeners",
                "listeners",
                "info",
                "certain",
                "Read from ss -H -tulne, which shows each listener's address.",
                "No service listens on every address or on your network",
                f"Saw: {_plural(loopback, 'service')} listen only on this machine, and "
                f"{_plural(tunnel, 'service')} only on the VPN's address.\n"
                "Means: other machines on your network can't reach those.\n"
                "Do: nothing.",
                Action("check", "See what listens", ("ss", "-H", "-tulne")),
                external=True,
            )
        ]
    shown = ", ".join(
        f"{item['proto'].upper()} {item['port']} ({item['label']})" for item in exposed[:_SHOWN]
    )
    more = " and more" if len(exposed) > _SHOWN else ""
    open_ports = [
        item
        for item in exposed
        if state == "on" and connections._let_in(firewall, item["proto"], item["port"])
    ]
    if state == "on":
        if open_ports:
            guard = (
                "firewalld's default zone lets "
                + ", ".join(f"{i['proto'].upper()} {i['port']}" for i in open_ports)
                + " in, so other machines can reach them."
            )
            severity = "medium"
        else:
            guard = (
                "firewalld's default zone doesn't open them, so other machines probably can't "
                "reach "
                "them now. A changed rule would change that."
            )
            severity = "low"
    elif state == "off":
        guard = (
            "firewalld isn't running, so it blocks nothing. Other firewall tools (nftables, ufw) "
            "aren't read here."
        )
        severity = "medium"
    else:
        guard = "Athena couldn't tell whether a firewall stops other machines reaching them."
        severity = "medium"
    return [
        section.finding(
            "recon.here.listeners",
            "listeners",
            severity,
            "certain",
            "Read from ss -H -tulne and firewalld.",
            f"{_plural(len(exposed), 'service')} can be reached on every address or your network",
            f"Saw: {shown}{more}, listening on every address or on your network's address. "
            f"{guard}\n"
            "Means: other machines that can reach this one may be able to connect to these. That's "
            "right for a service meant to be shared, and a risk for one meant only for this "
            "machine.\n"
            "Do: if only this machine uses a service, set it to listen on 127.0.0.1 only, or turn "
            "it "
            "off. `athena recon connections` names each one and how to change it.",
            Action("check", "See what listens", ("ss", "-H", "-tulne")),
            external=True,
        )
    ]


def _gateway_findings(gateway: dict, checks: list[Check]) -> list[Finding]:
    reason = _unread(gateway)
    if reason:
        checks.append(_check("gateway", "failed", f"The router couldn't be checked ({reason})."))
        return []
    if not gateway.get("ip"):
        checks.append(
            _check(
                "gateway", "skipped", "No default router is set, so there's no router to compare."
            )
        )
        return []
    if not gateway.get("seen"):
        checks.append(
            _check(
                "gateway",
                "skipped",
                "The router isn't in the neighbour table (or its entry isn't current), so its "
                "hardware address couldn't be compared. Athena doesn't ping to fill it in.",
            )
        )
        return []
    checks.append(_check("gateway", "ran"))
    shared = gateway.get("shared")
    if not isinstance(shared, int) or shared <= 0:
        return []
    dev = sanitize(str(gateway.get("dev", "")))[:20]
    return [
        section.finding(
            "recon.here.gateway_mac",
            "gateway",
            "medium",
            "possible",
            "Read from ip -j neigh: the kernel's table of addresses it already knows.",
            "The router's hardware address is shared with another address",
            f"Saw: the router at {gateway['ip']} has the same hardware address as "
            f"{_plural(shared, 'other IPv4 address')} on {dev}.\n"
            "Means: ARP spoofing is possible, where another device answers for the router so that "
            "traffic goes to it. Innocent causes are common: a router with several addresses, an "
            "access point that bridges, or an old entry from a device that had the address "
            "before.\n"
            "Do: look at the table with the command below. If it stays, check which device has the "
            "other address, in the router's own device list. Don't act on this alone.",
            Action("check", "See the neighbour table", ("ip", "-j", "neigh")),
            external=True,
        )
    ]


def _wifi_findings(wifi: dict, checks: list[Check]) -> list[Finding]:
    reason = _unread(wifi)
    if reason:
        status = "unsupported" if reason == "missing_program" else "failed"
        text = (
            "nmcli isn't installed, so the Wi-Fi security wasn't read."
            if status == "unsupported"
            else f"The Wi-Fi list couldn't be read ({reason}), so its security wasn't checked."
        )
        checks.append(_check("wifi", status, text))
        return []
    if not wifi.get("connected"):
        checks.append(
            _check(
                "wifi",
                "ran",
                "This machine isn't on Wi-Fi now, so there's no Wi-Fi security to check.",
            )
        )
        return []
    security = str(wifi.get("security", ""))
    if security == "unknown":
        checks.append(
            _check(
                "wifi",
                "unsupported",
                "nmcli's security text wasn't recognised, so it wasn't judged.",
            )
        )
        return []
    checks.append(_check("wifi", "ran"))
    words = security.split()
    if security == "":
        return [_wifi_finding("high", "Your Wi-Fi has no encryption", "no encryption (open)")]
    if "WEP" in words:
        return [_wifi_finding("high", "Your Wi-Fi uses WEP, which can be broken", "WEP")]
    if ("WPA1" in words or security == "WPA") and not {"WPA2", "WPA3"} & set(words):
        return [_wifi_finding("medium", "Your Wi-Fi uses WPA1, an old standard", "WPA1")]
    if "WPA3" in words and "WPA2" not in words:
        checks.append(
            _check("wifi_pmf", "ran", "WPA3 only, which requires protected management frames.")
        )
    else:
        checks.append(
            _check(
                "wifi_pmf",
                "unsupported",
                "nmcli doesn't say whether protected management frames are on, so it isn't "
                "checked.",
            )
        )
    return []


def _wifi_finding(severity: str, title: str, kind: str) -> Finding:
    return section.finding(
        "recon.here.wifi",
        "wifi",
        severity,
        "certain",
        "Read from nmcli's cached Wi-Fi list: the security of the network in use.",
        title,
        f"Saw: the Wi-Fi network this machine is using has {kind}.\n"
        "Means: anyone nearby can read and change traffic on it, unless the app encrypts it (https "
        "does, most of the time).\n"
        "Do: prefer a VPN, or a network that uses WPA2 or WPA3.",
        Action("list", "See the Wi-Fi networks nearby", radio.WIFI_LIST),
    )


# ---- The card


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    facts = next((f for f in findings if f.rule == "recon.here.facts"), None)
    lines = [facts.title if facts else "Not read"]
    flagged = [f for f in findings if f.severity in ("high", "medium", "low")]
    if flagged:
        worst = min(flagged, key=lambda f: SEVERITY_ORDER[f.severity])
        lines.append(f"{_plural(len(flagged), 'thing')} to look at: {worst.title}")
    else:
        lines.append("Nothing odd seen in what Athena could read")
    missed = sum(1 for check in checks if check.status in ("failed", "skipped", "unsupported"))
    if missed:
        lines.append(f"Couldn't check {_plural(missed, 'thing')}")
    return lines
