"""Connections: what this machine talks to, grouped by program, then owner (docs/recon-plan.md, 5).

`collect` reads `ss -H -tunae` (every socket, with its owning account and systemd unit, no root
needed) and `-tunap` (process names for your own programs), the default routes, the links (to spot
a VPN), the gateway's neighbour entry, `resolvectl status`, and the firewall's default zone, all
through the probe's fixed list. Owner names come from a local file (`asn.py`), never the network.

**What's kept.** Remote addresses are shown live by `athena recon connections --watch` and never
kept anywhere. So the snapshot this section saves holds, for each connection, only what kind of
place the other end is ("your router", "the internet"), its owner's name and number, and the
port. No remote address, and no address of this machine either, since your own public address
says which network you're on. `collect(addresses=True)` adds the remote addresses for the live
view only, and nothing that saves a snapshot passes it.

`judge` and `card` are pure. Rule ids are `recon.net.*`, `recon.vpn.*` and `recon.dns.*`.
"""

import ipaddress
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime
from pathlib import Path

from athena.contract import Action, Check, Finding
from athena.core import parsing
from athena.core.sanitize import sanitize
from athena.domains.recon import asn, section
from athena.safety import probe

NAME = "connections"
TITLE = "Connections"
SYS_ROOT = Path("/sys")
OUI = Path("/usr/share/hwdata/oui.txt")
FIREWALLD_SERVICES = (Path("/etc/firewalld/services"), Path("/usr/lib/firewalld/services"))
COMMANDS = {
    # firewall-cmd takes about 0.4 s to start, so it goes first and the rest run beside it.
    "firewall_state": ("firewall-cmd", "--state"),
    "firewall_services": ("firewall-cmd", "--list-services"),
    "firewall_ports": ("firewall-cmd", "--list-ports"),
    "sockets": ("ss", "-H", "-tunae"),
    "processes": ("ss", "-H", "-tunap"),
    "routes": ("ip", "-j", "route", "show", "default"),
    "routes6": ("ip", "-j", "-6", "route", "show", "default"),
    "links": ("ip", "-d", "-j", "link", "show"),
    "neighbours": ("ip", "-j", "neigh"),
    "dns": ("resolvectl", "status"),
    "accounts": ("getent", "passwd"),
}
# What the live view needs. It re-reads every few seconds, so it skips the slow firewall reads.
LIVE = ("sockets", "processes", "routes", "routes6", "accounts")
# Link kinds that carry a VPN or a tunnel. OpenVPN, Tailscale and most others use `tun`.
VPN_KINDS = frozenset({"wireguard", "tun", "tap", "ipip", "gre", "ip6tnl", "vti", "xfrm", "sit"})
# Established connections to these ports may be plain text. A port isn't proof of the protocol.
PLAIN_TEXT = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}
# A UDP socket on a high port with no peer is usually a program waiting for replies to its own
# requests, not a service. Linux hands these out from 32768 up.
EPHEMERAL = 32768
LIVE_STATES = frozenset({"ESTAB", "SYN-SENT", "SYN-RECV", "CLOSE-WAIT", "FIN-WAIT-1", "FIN-WAIT-2"})
PLACES = {
    "this machine": "this machine",
    "router": "your router",
    "local": "your local network",
    "carrier": "your internet provider's network",
    "multicast": "a group address on your network",
    "internet": "the internet",
    "unknown": "an address Athena couldn't read",
}
_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
)
_CARRIER = ipaddress.ip_network("100.64.0.0/10")
_PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:@ -]{0,63}")
_ACCOUNT = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?")
_DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}")
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}")
_PORT_RANGE = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?/(tcp|udp)$")
_XML_PORT = re.compile(r'<port\s+protocol="(tcp|udp)"\s+port="(\d{1,5})(?:-(\d{1,5}))?"')
_RESOLVED_KEY = re.compile(r"^\s*([A-Za-z][A-Za-z.]*(?: [A-Za-z.]+)*):(?:\s+(.*)|$)")
_MAKER = re.compile(r"^([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})\s+\(hex\)\s+(.+)$", re.M)


# ---- Reading


def collect(addresses: bool = False, run=None, paths=None, sys_root=None) -> dict:
    """Read sockets, routes, links, DNS and the firewall. Remote addresses only if asked.

    `addresses=True` is for the live view alone: it reads only what that view shows, and its
    result must never be saved.
    """
    run = run or probe.run
    names = LIVE if addresses else tuple(COMMANDS)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = dict(zip(names, pool.map(run, [COMMANDS[name] for name in names]), strict=True))
    outputs = {
        name: {"stdout": result.stdout if result.ok else "", "failure": result.failure}
        for name, result in results.items()
    }
    for name in COMMANDS:
        outputs.setdefault(name, {"stdout": "", "failure": "not read"})
    reader, why = asn.open_database(paths or asn.PATHS)
    return assemble(outputs, reader, why, addresses, sys_root or SYS_ROOT)


def assemble(
    outputs: dict[str, dict],
    reader: asn.Reader | None,
    why: str = "",
    addresses: bool = False,
    sys_root: Path = SYS_ROOT,
    today: date | None = None,
) -> dict:
    """Turn probe outputs into this section's snapshot. Tests call this with recorded outputs."""
    links = _links(outputs["links"])
    routes = {
        "failure": outputs["routes"]["failure"],
        "v4": _routes(outputs["routes"]["stdout"], links, sys_root),
        "v6_failure": outputs["routes6"]["failure"],
        "v6": _routes(outputs["routes6"]["stdout"], links, sys_root),
    }
    gateways = _gateways(outputs)
    sockets = parsing.ss_sockets(outputs["sockets"]["stdout"])
    prefixes = _own_prefixes(sockets)
    accounts = _accounts(outputs["accounts"]["stdout"])
    processes = {
        _key(found): found["process"]
        for found in parsing.ss_sockets(outputs["processes"]["stdout"])
        if found["process"]
    }
    items, closing = [], 0
    for found in sockets:
        if found["state"] == "TIME-WAIT" or found["inode"] == 0:
            closing += 1  # Closing down, and held by no program any more.
            continue
        items.append(_socket(found, processes, accounts, gateways, prefixes, reader, addresses))
    return {
        "sockets": {
            "failure": outputs["sockets"]["failure"],
            "items": items,
            "closing": closing,
        },
        "processes": {"failure": outputs["processes"]["failure"]},
        "owners": _owners(reader, why, today),
        "routes": routes,
        "links": links,
        "dns": _dns(outputs["dns"], gateways, prefixes, reader),
        "gateway_maker": _gateway_maker(outputs),
        "firewall": _firewall(outputs),
    }


def _key(found: dict) -> tuple:
    return (found["proto"], found["state"], tuple(found["local"]), tuple(found["peer"]))


def _socket(found, processes, accounts, gateways, prefixes, reader, addresses) -> dict:
    host, _device, port = found["local"]
    process = processes.get(_key(found), "")
    uid = found["uid"]
    item = {
        "proto": found["proto"],
        "state": found["state"],
        "bind": _bind(host),
        "families": _families(host),
        "port": int(port) if port.isdecimal() else None,
        "program": process if _PROGRAM.fullmatch(process) else "",
        "unit": found["unit"],
        # ss prints no uid for root, and a socket held by nobody was skipped before this.
        "account": "root" if uid is None else accounts.get(uid, f"uid {uid}"),
        "peer": None,
    }
    peer_host, _peer_device, peer_port = found["peer"]
    if found["state"] not in ("LISTEN", "UNCONN") and peer_port.isdecimal():
        place = _place(peer_host, gateways, prefixes)
        number, name = (
            asn.owner(reader, peer_host) if reader and place == "internet" else (None, "")
        )
        item["peer"] = {"place": place, "owner": name, "asn": number, "port": int(peer_port)}
        if addresses:
            item["peer"]["address"] = peer_host
    return item


def _bind(host: str) -> str:
    if parsing.every_address(host):
        return "everywhere"
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return "address"
    if parsed.is_loopback:
        return "loopback"
    return "link" if parsed.is_link_local else "address"


def _families(host: str) -> list[str]:
    if host in ("*", ""):
        return ["IPv4", "IPv6"]
    return ["IPv6"] if ":" in host else ["IPv4"]


def _place(host: str, gateways: set[str], prefixes: set) -> str:
    """What kind of place an address is, named without any data and without the network."""
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return "unknown"
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        parsed = parsed.ipv4_mapped
    if parsed.is_loopback:
        return "this machine"
    if str(parsed) in gateways:
        return "router"
    if parsed.is_multicast:
        return "multicast"
    if any(parsed in network for network in _LOCAL_NETWORKS if network.version == parsed.version):
        return "local"
    if parsed.version == 6 and ipaddress.ip_network(f"{parsed}/64", strict=False) in prefixes:
        return "local"
    if parsed.version == 4 and parsed in _CARRIER:
        return "carrier"
    if parsed.is_unspecified:
        return "unknown"
    return "internet"


def _own_prefixes(sockets: list[dict]) -> set:
    """This machine's own IPv6 /64s, from its sockets, so a neighbour in them counts as local."""
    found = set()
    for item in sockets:
        try:
            parsed = ipaddress.ip_address(item["local"][0])
        except ValueError:
            continue
        if parsed.version == 6 and not (parsed.is_loopback or parsed.is_link_local):
            found.add(ipaddress.ip_network(f"{parsed}/64", strict=False))
    return found


def _gateways(outputs: dict) -> set[str]:
    found = set()
    for name in ("routes", "routes6"):
        for route in _route_list(outputs[name]["stdout"]):
            gateway = route.get("gateway")
            if isinstance(gateway, str):
                found.add(gateway)
    return found


def _route_list(text: str) -> list[dict]:
    data = parsing.json_or(text, [])
    return [route for route in data if isinstance(route, dict)] if isinstance(data, list) else []


def _routes(text: str, links: dict, sys_root: Path) -> list[dict]:
    vpn = {link["name"] for link in links["vpn"]}
    found = []
    for route in _route_list(text):
        device = route.get("dev")
        if not isinstance(device, str) or not _DEVICE.fullmatch(device):
            device = ""
        found.append(
            {
                "dev": device,
                "type": str(route.get("type", "unicast"))[:20],
                "vpn": device in vpn,
                "usb": bool(device) and _is_usb(device, sys_root),
            }
        )
    return found


def _is_usb(device: str, sys_root: Path) -> bool:
    try:
        return (
            sys_root / "class" / "net" / device / "device" / "subsystem"
        ).resolve().name == "usb"
    except OSError:
        return False


def _links(source: dict) -> dict:
    data = parsing.json_or(source["stdout"], [])
    vpn = []
    for link in data if isinstance(data, list) else []:
        if not isinstance(link, dict):
            continue
        name = link.get("ifname")
        info = link.get("linkinfo")
        kind = info.get("info_kind") if isinstance(info, dict) else None
        if isinstance(name, str) and _DEVICE.fullmatch(name) and kind in VPN_KINDS:
            flags = link.get("flags") if isinstance(link.get("flags"), list) else []
            vpn.append({"name": name, "kind": kind, "up": "UP" in flags})
    return {"failure": source["failure"], "vpn": vpn}


def _accounts(text: str) -> dict[int, str]:
    found = {}
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[2].isdecimal() and _ACCOUNT.fullmatch(fields[0]):
            found.setdefault(int(fields[2]), fields[0])
    return found


def _owners(reader: asn.Reader | None, why: str, today: date | None) -> dict:
    if reader is None:
        return {"status": "missing" if why == "missing" else "failed", "reason": why}
    built = reader.built()
    age = None
    if built:
        age = ((today or datetime.now(UTC).date()) - date.fromisoformat(built)).days
    return {
        "status": "ok",
        "reason": "",
        "database": str(reader.metadata.get("database_type", ""))[:100],
        "built": built,
        "age_days": age,
        "credit": asn.CREDIT,
    }


def _dns(source: dict, gateways: set[str], prefixes: set, reader) -> dict:
    """What `resolvectl status` says about where lookups go, and whether they're encrypted."""
    if source["failure"]:
        return {"failure": source["failure"]}
    blocks = _resolved_blocks(source["stdout"])
    default = [block for block in blocks if block.get("Default Route", "") == "yes"]
    chosen = default or [block for block in blocks if block.get("DNS Servers")]
    globals_ = next((block for block in blocks if block["name"] == "Global"), {})
    protocols = " ".join(block.get("Protocols", "") for block in chosen) or globals_.get(
        "Protocols", ""
    )
    servers, current = [], None
    for block in [globals_, *chosen]:
        for address in block.get("DNS Servers", "").split():
            servers.append(_server(address, gateways, prefixes, reader))
        if block.get("Current DNS Server") and current is None:
            current = _server(block["Current DNS Server"], gateways, prefixes, reader)
    return {
        "failure": "",
        "dot": _dot(protocols),
        "dnssec": _protocol_value(protocols, "DNSSEC"),
        "servers": servers,
        "current": current,
    }


def _resolved_blocks(text: str) -> list[dict]:
    """`resolvectl status` split into its Global and Link blocks, with wrapped values joined.

    A key is words then ": ". An IPv6 address on a wrapped line has colons but never ": ".
    """
    blocks: list[dict] = []
    key = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        match = _RESOLVED_KEY.match(line)
        if not line.startswith(" ") and not match:
            blocks.append({"name": line.strip()})
            key = ""
            continue
        if not blocks:
            blocks.append({"name": "Global"})
        if match:
            key = match[1]
            blocks[-1][key] = (match[2] or "").strip()
        elif key:
            blocks[-1][key] = f"{blocks[-1][key]} {line.strip()}".strip()
    return blocks


def _dot(protocols: str) -> str:
    if "+DNSOverTLS" in protocols:
        return "on"
    value = _protocol_value(protocols, "DNSOverTLS")
    if value == "opportunistic":
        return "opportunistic"
    if "-DNSOverTLS" in protocols or value == "no":
        return "off"
    return "unknown"


def _protocol_value(protocols: str, name: str) -> str:
    match = re.search(rf"(?:^|\s){name}=(\S+)", protocols)
    return match[1][:40] if match else ""


def _server(text: str, gateways, prefixes, reader) -> dict:
    """One DNS server as a kind of place and owner. Its address isn't kept (see the docstring)."""
    address = text.split("#")[0].split("%")[0]
    place = _place(address, gateways, prefixes)
    name = asn.owner(reader, address)[1] if reader and place == "internet" else ""
    return {"place": place, "owner": name}


def _gateway_maker(outputs: dict) -> str:
    """Who made the router, from its hardware address's first half. The address isn't kept."""
    gateways = {route.get("gateway") for route in _route_list(outputs["routes"]["stdout"])}
    data = parsing.json_or(outputs["neighbours"]["stdout"], [])
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict) or entry.get("dst") not in gateways:
            continue
        hardware = str(entry.get("lladdr", ""))
        if not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", hardware):
            continue
        if int(hardware[:2], 16) & 0x02:
            return ""  # Locally administered: made up, so it names no maker.
        return _maker(hardware[:8].replace(":", "-").upper())
    return ""


def _maker(prefix: str) -> str:
    try:
        with OUI.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith(prefix):
                    match = _MAKER.match(line.rstrip("\n"))
                    return match[2].strip()[:80] if match else ""
    except OSError:
        return ""
    return ""


def _firewall(outputs: dict) -> dict:
    state = outputs["firewall_state"]
    text = state["stdout"].strip()
    if state["failure"] == "missing_program":
        return {"state": "unknown", "reason": "firewalld isn't installed", "open": []}
    if text == "running":
        opened = []
        for service in outputs["firewall_services"]["stdout"].split():
            if _SERVICE.fullmatch(service):
                opened += _service_ports(service)
        for item in outputs["firewall_ports"]["stdout"].split():
            match = _PORT_RANGE.match(item)
            if match:
                low = int(match[1])
                opened.append([match[3], low, int(match[2] or low)])
        known = (
            not outputs["firewall_ports"]["failure"] and not outputs["firewall_services"]["failure"]
        )
        return {"state": "on", "reason": "" if known else "its open ports", "open": opened}
    if text == "not running":
        return {"state": "off", "reason": "", "open": []}
    return {"state": "unknown", "reason": "firewalld didn't say", "open": []}


def _service_ports(service: str) -> list[list]:
    for folder in FIREWALLD_SERVICES:
        try:
            text = (folder / f"{service}.xml").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        return [[proto, int(low), int(high or low)] for proto, low, high in _XML_PORT.findall(text)]
    return []


# ---- Judging


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    sockets = data.get("sockets") or {}
    if not isinstance(sockets.get("items"), list) or sockets.get("failure"):
        why = sockets.get("failure") or "no socket list"
        return [], [
            Check(
                section.check_id(NAME, "sockets"),
                "failed",
                f"`ss -H -tunae` gave nothing ({why}), so Athena couldn't see any connections.",
            )
        ]
    items = sockets["items"]
    owners = data.get("owners", {})
    checks = [Check(section.check_id(NAME, "sockets"), "ran")]
    checks.append(_processes_check(data))
    checks.append(_owners_check(owners))
    findings = [_summary(items, owners), *_listeners(items, data.get("firewall", {}))]
    findings += _unknown_owner(items) + _plain_text(items)
    if owners.get("status") != "ok":
        findings.append(_no_owner_data(owners))
    route_findings, route_checks = _route_rules(data)
    dns_findings, dns_checks = _dns_rules(data.get("dns") or {"failure": "not read"})
    firewall = data.get("firewall", {})
    if firewall.get("state") == "unknown":
        why = firewall.get("reason", "")
        checks.append(
            Check(
                section.check_id(NAME, "firewall"),
                "skipped",
                f"Athena reads only firewalld ({why}), so it can't say which ports other machines "
                "can reach. Check yours with: sudo nft list ruleset",
            )
        )
    else:
        checks.append(Check(section.check_id(NAME, "firewall"), "ran"))
    return findings + route_findings + dns_findings, checks + route_checks + dns_checks


def _processes_check(data: dict) -> Check:
    failure = (data.get("processes") or {}).get("failure", "")
    if failure:
        return Check(
            section.check_id(NAME, "programs"),
            "failed",
            f"`ss -H -tunap` failed ({failure}), so connections are named by service only.",
        )
    return Check(section.check_id(NAME, "programs"), "ran")


def _owners_check(owners: dict) -> Check:
    if owners.get("status") == "ok":
        return Check(section.check_id(NAME, "owners"), "ran")
    if owners.get("status") == "missing":
        reason = (
            "No owner database is installed, so Athena couldn't name who runs the other end. "
            f"Install one: {asn.install_hint()}"
        )
        return Check(section.check_id(NAME, "owners"), "skipped", reason)
    return Check(
        section.check_id(NAME, "owners"),
        "failed",
        f"The owner database couldn't be used: {owners.get('reason', '')}",
    )


def unit_name(unit: str) -> str:
    """A unit's plain name: `app-org.mozilla.firefox@b27...service` is `org.mozilla.firefox`."""
    name = re.sub(r"\.(service|scope|socket|mount)$", "", unit)
    name = name.removeprefix("app-").split("@")[0]
    return re.sub(r"-\d+$", "", name) if unit.endswith(".scope") else name


def label(item: dict) -> str:
    """What a person would call the program behind a socket."""
    program, unit = item.get("program", ""), unit_name(item.get("unit", ""))
    if program and unit and program not in unit and not unit.startswith(program):
        return f"{program} (in {unit})"
    return program or unit or "unknown"


def owner_label(peer: dict) -> str:
    if peer["place"] == "internet":
        return peer.get("owner") or "unknown owner"
    return PLACES.get(peer["place"], peer["place"])


def connected(items: list[dict]) -> list[dict]:
    """Sockets talking to another machine right now, not to this one."""
    return [
        item
        for item in items
        if item["peer"] and item["state"] in LIVE_STATES and item["peer"]["place"] != "this machine"
    ]


def groups(items: list[dict]) -> list[tuple[str, int, Counter]]:
    """Each program with its connection count and owners, the busiest first."""
    found: dict[str, Counter] = {}
    for item in connected(items):
        found.setdefault(label(item), Counter())[owner_label(item["peer"])] += 1
    ordered = sorted(found.items(), key=lambda pair: (-sum(pair[1].values()), pair[0]))
    return [(name, sum(owners.values()), owners) for name, owners in ordered]


def graph(data: dict) -> dict:
    """What this machine talks to, as a graph for the map: kinds of place and owner names only.

    Nodes are this machine, each kind of place nearby (your router, your local network, your
    internet provider's network) and each organisation on the internet, with how many
    connections go there and which programs make them. The `link` says how this machine reaches
    the router: the default route's interface and whether it's Wi-Fi, wired, USB or a VPN. A
    remote address is never in it: the snapshot this reads holds none.
    """
    sockets = data.get("sockets") if isinstance(data, dict) else None
    if not isinstance(sockets, dict) or sockets.get("failure") or "items" not in sockets:
        reason = sockets.get("failure") if isinstance(sockets, dict) else ""
        return {"read": False, "why": sanitize(str(reason or "not read"))[:80], "nodes": []}
    places: dict[tuple[str, str], dict] = {}
    for item in connected(sockets["items"]):
        peer = item["peer"]
        place = peer["place"]
        owner = sanitize(peer.get("owner") or "")[:80] if place == "internet" else ""
        node = places.setdefault(
            (place, owner),
            {
                "place": place,
                "label": owner or owner_label(peer),
                "owned": bool(owner),
                "connections": 0,
                "programs": Counter(),
            },
        )
        node["connections"] += 1
        node["programs"][sanitize(label(item))[:60]] += 1
    nodes = []
    for node in sorted(places.values(), key=lambda n: (-n["connections"], n["label"])):
        programs = sorted(node["programs"].items(), key=lambda pair: (-pair[1], pair[0]))
        nodes.append({**node, "programs": [name for name, _count in programs]})
    routes = data.get("routes") if isinstance(data.get("routes"), dict) else {}
    default = next((r for r in routes.get("v4") or [] if isinstance(r, dict) and r.get("dev")), {})
    default = default or next(
        (r for r in routes.get("v6") or [] if isinstance(r, dict) and r.get("dev")), {}
    )
    device = str(default.get("dev", ""))
    how = (
        "VPN"
        if default.get("vpn")
        else "USB"
        if default.get("usb")
        else "Wi-Fi"
        if device.startswith("wl")
        else "wired"
        if device.startswith(("en", "eth"))
        else ""
    )
    return {
        "read": True,
        "why": "",
        "link": {"device": device if _DEVICE.fullmatch(device) else "", "how": how},
        "gateway_maker": sanitize(str(data.get("gateway_maker") or ""))[:60],
        "nodes": nodes,
        "owner_names": (data.get("owners") or {}).get("status") == "ok",
    }


def _owners_text(owners: Counter) -> str:
    return "; ".join(
        f"{name} ({count})" if count > 1 else name
        for name, count in sorted(owners.items(), key=lambda pair: (-pair[1], pair[0]))
    )


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _summary(items: list[dict], owners: dict) -> Finding:
    grouped = groups(items)
    total = sum(count for _name, count, _owners in grouped)
    organisations = {
        item["peer"]["owner"]
        for item in connected(items)
        if item["peer"]["place"] == "internet" and item["peer"]["owner"]
    }
    named = owners.get("status") == "ok"
    credit = f" {asn.CREDIT} ({asn.LICENCE}), so they're likely, not certain." if named else ""
    if not grouped:
        return section.finding(
            "recon.net.programs",
            "connections",
            "info",
            "certain",
            "Read from ss -tunae.",
            "No connections to other machines right now",
            "Saw: no program on this machine is talking to another machine at the moment.\n"
            "Means: nothing is sending or receiving over the network right now.\n"
            "Do: nothing. Watch it live with `athena recon connections --watch`.",
            Action(
                "watch", "Watch connections live", ("athena", "recon", "connections", "--watch")
            ),
        )
    lines = [
        f"  {name}: {_plural(count, 'connection')}, to {_owners_text(o)}"
        for name, count, o in grouped
    ]
    to = f", to {_plural(len(organisations), 'organisation')}" if organisations else ""
    age = owners.get("age_days")
    stale = (
        f"\nThe owner data is {age} days old. Update it: {asn.upgrade_hint()}"
        if isinstance(age, int) and age > 120
        else ""
    )
    return section.finding(
        "recon.net.programs",
        "connections",
        "info",
        "likely" if named else "certain",
        f"Read from ss -tunae and -tunap.{credit}",
        f"{_plural(total, 'connection')} from {_plural(len(grouped), 'program')}{to}",
        "Saw: these programs are talking to other machines right now:\n"
        + "\n".join(lines)
        + "\nMeans: each line is a program and who runs the machines at the other end. Big "
        "names like Cloudflare, Google or Amazon are normal: most websites and apps run on them."
        + (f"\n{asn.CREDIT}, so a name is likely, not certain." if named else "")
        + stale
        + "\nDo: if a program surprises you, find out what it is before anything else. Watch "
        "connections come and go with `athena recon connections --watch`, which shows the "
        "addresses too and keeps none of them.",
        Action("watch", "Watch connections live", ("athena", "recon", "connections", "--watch")),
        Action("list", "See every socket yourself", ("ss", "-tunap")),
        lessons=("ports-and-firewalls",),
    )


# What some services are for, when listening on every address is what they're meant to do.
_MEANT = {
    "sshd": "It's the SSH server, which exists so other machines can log in. "
    "`athena overview ssh` checks how it's set up.",
    "avahi-daemon": "It's mDNS, how this machine finds printers and other devices nearby and "
    "announces itself to them.",
    "org.kde.kdeconnect.daemon": "It's KDE Connect, which pairs your phone with this computer "
    "over Wi-Fi.",
    "passim": "It's Passim, which shares firmware update files with other machines on your "
    "network to save downloads.",
    "cups-browsed": "It finds network printers.",
    "chronyd": "It keeps the clock right.",
}
_LLMNR = (
    "It's LLMNR, an old way for machines on one network to look up each other's names. "
    "Few networks need it, and on a shared one others can answer with false names."
)
# Services that are rarely meant to be reached from other machines, with how to stop that.
_DATABASES = {
    "valkey": ("/etc/valkey/valkey.conf", "set `bind 127.0.0.1 -::1`"),
    "redis": ("/etc/redis/redis.conf", "set `bind 127.0.0.1 -::1`"),
    "postgresql": ("/var/lib/pgsql/data/postgresql.conf", "set `listen_addresses = 'localhost'`"),
    "mariadb": ("/etc/my.cnf.d/mariadb-server.cnf", "set `bind-address = 127.0.0.1`"),
    "mysqld": ("/etc/my.cnf.d/mysql-server.cnf", "set `bind-address = 127.0.0.1`"),
    "mongod": ("/etc/mongod.conf", "set `bindIp: 127.0.0.1`"),
    "memcached": ("/etc/sysconfig/memcached", 'set `OPTIONS="-l 127.0.0.1"`'),
    "ollama": ("", 'add `Environment="OLLAMA_HOST=127.0.0.1:11434"` under [Service]'),
    "elasticsearch": ("/etc/elasticsearch/elasticsearch.yml", "set `network.host: 127.0.0.1`"),
}


def _service_kind(name: str) -> str:
    for known in _DATABASES:
        if name == known or name.startswith(f"{known}-") or name == f"{known}-server":
            return known
    return ""


def _let_in(firewall: dict, proto: str, port: int) -> bool:
    return any(
        kind == proto and low <= port <= high for kind, low, high in firewall.get("open", [])
    )


def listening_everywhere(items: list[dict]) -> dict[str, list[dict]]:
    """Services waiting for connections on every address, by unit or program."""
    found: dict[str, list[dict]] = {}
    for item in items:
        if item["bind"] != "everywhere" or item["port"] is None:
            continue
        if item["proto"] == "tcp" and item["state"] != "LISTEN":
            continue
        if item["proto"] == "udp" and (item["state"] != "UNCONN" or item["port"] >= EPHEMERAL):
            continue
        found.setdefault(item["unit"] or item["program"] or "", []).append(item)
    return found


def _listeners(items: list[dict], firewall: dict) -> list[Finding]:
    findings = []
    for owner, sockets in sorted(listening_everywhere(items).items()):
        if not owner:
            continue  # No unit and no program: `unknown_owner` reports these, without a guess.
        findings.append(_listener(owner, sockets, firewall))
    return findings


def _listener(owner: str, sockets: list[dict], firewall: dict) -> Finding:
    name = unit_name(owner) if owner.endswith((".service", ".scope")) else owner
    ports = sorted({(item["proto"], item["port"]) for item in sockets})
    families = sorted({family for item in sockets for family in item["families"]})
    accounts = sorted({item["account"] for item in sockets})
    shown = ", ".join(f"{proto.upper()} {port}" for proto, port in ports)
    state = firewall.get("state", "unknown")
    reachable = [f"{p.upper()} {n}" for p, n in ports if _let_in(firewall, p, n)]
    if state == "on" and reachable:
        guard = (
            f"Your firewall's default zone lets in {', '.join(reachable)}, so other devices on "
            "your network can reach it."
        )
        exposed = True
    elif state == "on":
        guard = (
            "Your firewall's default zone doesn't list these ports, so other machines probably "
            "can't reach it now. One changed rule or a different network zone would change that."
        )
        exposed = False
    elif state == "off":
        guard = "Your firewall is off, so any device on your network can reach it."
        exposed = True
    else:
        guard = "Athena couldn't tell whether a firewall stops other machines reaching it."
        exposed = True
    saw = (
        f"Saw: {owner}, running as {', '.join(accounts)}, listens on every address "
        f"({' and '.join(families)}) at {shown}. {guard}"
    )
    kind = _service_kind(name)
    user_app = owner.endswith(".scope") or owner.startswith("app-")
    if kind:
        path, change = _DATABASES[kind]
        where = (
            f"in {path}, {change}" if path else f"run `sudo systemctl edit {owner}` and {change}"
        )
        means = (
            f"Means: anything on the same network can try to talk to it. {name} stores or serves "
            "data, and services like it are rarely meant for other machines. Many have no "
            "password until you set one."
        )
        do = (
            "Do: if only this machine uses it, make it listen on loopback (127.0.0.1) only: "
            f"{where}, then restart it. If you don't use it at all, turn it off."
        )
        actions = []
        if path:
            actions.append(
                Action(
                    "edit",
                    "Edit its settings",
                    ("sudoedit", path),
                    "system_change",
                    needs_root=True,
                )
            )
        else:
            actions.append(
                Action(
                    "edit",
                    "Edit the service",
                    ("sudo", "systemctl", "edit", owner),
                    "system_change",
                    needs_root=True,
                )
            )
        actions += [
            Action(
                "restart",
                "Restart it with the new setting",
                ("sudo", "systemctl", "restart", owner),
                "system_change",
                needs_root=True,
            ),
            Action(
                "off",
                "Or turn it off for good",
                ("sudo", "systemctl", "disable", "--now", owner),
                "system_change",
                needs_root=True,
                undo=("sudo", "systemctl", "enable", "--now", owner),
            ),
            Action("check", "Check what it listens on", ("ss", "-tlne")),
        ]
        severity = "medium" if exposed else "low"
    elif name == "systemd-resolved":
        means = f"Means: {_LLMNR[0].lower()}{_LLMNR[1:]}"
        do = (
            "Do: unless something on your network needs it, turn it off: in "
            "/etc/systemd/resolved.conf, set `LLMNR=no`, then restart systemd-resolved."
        )
        actions = [
            Action(
                "edit",
                "Edit resolved's settings",
                ("sudoedit", "/etc/systemd/resolved.conf"),
                "system_change",
                needs_root=True,
            ),
            Action(
                "restart",
                "Restart it",
                ("sudo", "systemctl", "restart", "systemd-resolved"),
                "system_change",
                needs_root=True,
            ),
        ]
        severity = "low"
    elif name in _MEANT:
        means = f"Means: {_MEANT[name][0].lower()}{_MEANT[name][1:]} Listening is its job."
        do = (
            "Do: nothing, if you use it. If you don't, turning it off closes these ports."
            if not user_app
            else "Do: nothing, if you use it. If you don't, turn it off in its own settings."
        )
        actions = [Action("check", "Check what it listens on", ("ss", "-tulne"))]
        if not user_app:
            actions.append(
                Action(
                    "off",
                    "Turn it off if you don't use it",
                    ("sudo", "systemctl", "disable", "--now", owner),
                    "system_change",
                    needs_root=True,
                    undo=("sudo", "systemctl", "enable", "--now", owner),
                )
            )
        severity = "info"
    else:
        means = (
            "Means: anything on the same network can try to connect to it. That's right for a "
            "service meant to be shared, and a risk for one meant only for this machine."
        )
        do = (
            "Do: if only this machine uses it, look in its settings for a `bind`, `listen` or "
            "`host` option and set it to 127.0.0.1. If you don't use it, turn it off."
        )
        actions = [Action("check", "See how it's started", ("systemctl", "cat", owner))]
        if user_app:
            actions = [Action("check", "Check what it listens on", ("ss", "-tulne"))]
        else:
            actions.append(
                Action(
                    "off",
                    "Turn it off if you don't use it",
                    ("sudo", "systemctl", "disable", "--now", owner),
                    "system_change",
                    needs_root=True,
                    undo=("sudo", "systemctl", "enable", "--now", owner),
                )
            )
        severity = "low" if exposed else "info"
    return section.finding(
        "recon.net.listens_everywhere",
        owner,
        severity,
        "certain",
        "Read from ss -tunae, which names each socket's systemd unit.",
        f"{name} listens on every address, at {shown}",
        f"{saw}\n{means}\n{do}",
        *actions,
        lessons=("ports-and-firewalls",),
    )


def _unknown_owner(items: list[dict]) -> list[Finding]:
    unowned = [item for item in items if not item["unit"] and not item["program"]]
    if not unowned:
        return []
    shown = sorted(
        {f"{item['proto'].upper()} {item['port']} ({item['state']})" for item in unowned}
    )
    return [
        section.finding(
            "recon.net.unknown_owner",
            "unowned",
            "low",
            "certain",
            "Read from ss -tunae: these sockets have no systemd unit, and ss named no process.",
            f"{_plural(len(unowned), 'socket')} with an owner Athena couldn't see",
            f"Saw: {', '.join(shown[:12])}{' and more' if len(shown) > 12 else ''}. Neither a "
            "systemd unit nor a program of yours was named for them.\n"
            "Means: Athena couldn't see what owns these, and won't guess. The kernel itself "
            "holds some sockets (a WireGuard VPN's, for example), and another account's programs "
            "are hidden from you.\n"
            "Do: see their owners with root, which shows every process.",
            Action("see", "See every socket's program", ("sudo", "ss", "-tunaep"), needs_root=True),
        )
    ]


def _plain_text(items: list[dict]) -> list[Finding]:
    found: dict[str, set] = {}
    for item in connected(items):
        port = item["peer"]["port"]
        if port in PLAIN_TEXT and item["proto"] == "tcp":
            found.setdefault(label(item), set()).add((port, owner_label(item["peer"])))
    findings = []
    for name, seen in sorted(found.items()):
        shown = "; ".join(
            f"{PLAIN_TEXT[port]} (port {port}) to {who}" for port, who in sorted(seen)
        )
        findings.append(
            section.finding(
                "recon.net.plain_text",
                name,
                "low",
                "possible",
                "Only the port is known. A port isn't proof of what's sent over it.",
                f"{name} may be talking without encryption",
                f"Saw: {name} is connected using {shown}.\n"
                "Means: these ports usually carry plain text, which anyone on the network path "
                "can read, such as others on a public Wi-Fi. It may still be encrypted: the port "
                "alone doesn't prove it.\n"
                "Do: use the encrypted version where there is one (https, IMAPS on 993, "
                "SFTP instead of FTP, SSH instead of Telnet).",
                Action("list", "See these connections", ("ss", "-tnp")),
            )
        )
    return findings


def _no_owner_data(owners: dict) -> Finding:
    missing = owners.get("status") == "missing"
    return section.finding(
        "recon.net.owner_data",
        "owners",
        "info",
        "certain",
        "Looked for " + ", ".join(str(path) for path in asn.PATHS),
        "Athena couldn't name who owns the other ends",
        (
            "Saw: no owner database is installed."
            if missing
            else f"Saw: the owner database couldn't be used ({owners.get('reason', '')})."
        )
        + "\nMeans: connections are grouped by program, but not by who runs the machines at the "
        "other end.\n"
        "Do: install DB-IP's free owner data. To install it, "
        f"{asn.install_hint()}. Athena reads it from disk, so looking "
        "up a name never contacts anything.",
        *_owner_install(),
    )


def _owner_install() -> tuple[Action, ...]:
    """The install step, only when its command is known here."""
    argv = asn.install_argv()
    if not argv:
        return ()
    return (
        Action(
            "install",
            "Install the owner data",
            argv,
            "system_change",
            needs_root=True,
            needs_network=True,
        ),
    )


def _route_rules(data: dict) -> tuple[list[Finding], list[Check]]:
    routes, links = data.get("routes") or {}, data.get("links") or {}
    findings, checks = [], []
    if routes.get("failure") or links.get("failure"):
        why = routes.get("failure") or links.get("failure")
        return [], [
            Check(
                section.check_id(NAME, "vpn"),
                "failed",
                f"`ip` failed ({why}), so Athena couldn't check routes or VPNs.",
            )
        ]
    v4, v6 = routes.get("v4", []), routes.get("v6", [])
    v6_known = not routes.get("v6_failure")
    vpns = [link for link in links.get("vpn", []) if link.get("up")]
    checks.append(Check(section.check_id(NAME, "routes"), "ran"))
    findings += _route_findings(v4, v6)
    if not vpns:
        findings.append(_vpn_off())
        checks.append(
            Check(
                section.check_id(NAME, "vpn"),
                "ran",
                "A VPN using IPsec without its own link wouldn't show here.",
            )
        )
        return findings, checks
    names = ", ".join(f"{link['name']} ({link['kind']})" for link in vpns)
    if not any(route["vpn"] for route in v4):
        checks.append(
            Check(
                section.check_id(NAME, "vpn"),
                "unsupported",
                f"A VPN link is up ({names}), but the main routing table sends IPv4 elsewhere. "
                "It may route through its own table, as WireGuard tools do, which Athena doesn't "
                "read, so it can't tell whether all traffic goes through it. Check with: "
                "ip rule; ip route show table all",
            )
        )
        return findings, checks
    checks.append(Check(section.check_id(NAME, "vpn"), "ran"))
    outside = [route for route in v6 if not route["vpn"] and route["type"] == "unicast"]
    if outside and not any(route["vpn"] for route in v6):
        devices = ", ".join(sorted({route["dev"] for route in outside}))
        findings.append(
            section.finding(
                "recon.vpn.ipv6_outside",
                "ipv6",
                "high",
                "likely",
                "Read from ip route: IPv4's default route uses the VPN, IPv6's doesn't.",
                "Some of your traffic skips the VPN",
                f"Saw: the VPN ({names}) carries IPv4, but IPv6 still goes out through "
                f"{devices}.\n"
                "Means: any site reachable over IPv6, which includes most big ones, sees your "
                "real address and your network can see where you go. This is a common leak.\n"
                "Do: turn on IPv6 in your VPN's settings if it offers it. If not, turn IPv6 off "
                "on the connection while the VPN is on.",
                Action(
                    "check", "See the IPv6 default route", ("ip", "-6", "route", "show", "default")
                ),
                Action(
                    "off",
                    "Turn IPv6 off on that connection",
                    ("nmcli", "connection", "modify", "CONNECTION", "ipv6.method", "disabled"),
                    "system_change",
                    undo=("nmcli", "connection", "modify", "CONNECTION", "ipv6.method", "auto"),
                ),
            )
        )
    else:
        findings.append(
            section.finding(
                "recon.vpn.on",
                "vpn",
                "info",
                "likely",
                "Read from ip link and ip route.",
                "Your traffic goes through a VPN",
                f"Saw: a VPN link is up ({names}), and the default routes use it.\n"
                "Means: your network and internet provider see that you use a VPN, but not "
                "where you go. The VPN's operator can see that instead.\n"
                "Do: nothing. Check now and then that IPv6 goes through it too.",
            )
        )
    if not v6_known:
        checks.append(
            Check(
                section.check_id(NAME, "ipv6"),
                "failed",
                "Athena couldn't read IPv6 routes, so it can't tell if IPv6 skips the VPN.",
            )
        )
    return findings, checks


def _route_findings(v4: list[dict], v6: list[dict]) -> list[Finding]:
    findings = []
    usb = sorted({route["dev"] for route in v4 + v6 if route["usb"]})
    devices = sorted({route["dev"] for route in v4 if route["type"] == "unicast" and route["dev"]})
    if usb or len(devices) > 1:
        which = ", ".join(usb or devices)
        findings.append(
            section.finding(
                "recon.net.new_route",
                which,
                "medium",
                "possible",
                "Read from ip route and /sys/class/net.",
                "Traffic may leave through a USB network card"
                if usb
                else "This machine has more than one way out to the internet",
                f"Saw: a default route goes through {which}"
                + (", which is a USB network adapter." if usb else ", more than one link.")
                + "\nMeans: a USB device that adds a network card can quietly send your traffic "
                "through itself. That's one thing a hostile stick can do (`recon.usb.adds_network` "
                "in `athena recon usb`). A phone you're tethering does this on purpose.\n"
                "Do: if you didn't plug in a network adapter or start tethering, unplug the "
                "newest USB device.",
                Action("check", "See the default routes", ("ip", "route", "show", "default")),
                Action("usb", "See what's plugged in", ("athena", "recon", "usb")),
            )
        )
    return findings


def _vpn_off() -> Finding:
    return section.finding(
        "recon.vpn.off",
        "vpn",
        "info",
        "likely",
        "Read from ip link: no WireGuard, tun or other tunnel link is up.",
        "No VPN is on",
        "Saw: no VPN link is up.\n"
        "Means: your network, and your internet provider, can see which sites you connect to, "
        "though not what's inside encrypted (https) connections. At home that's usually fine. "
        "On public Wi-Fi it matters more.\n"
        "Do: nothing at home. On a network you don't trust, a VPN you trust hides where you go "
        "from that network.",
    )


def _dns_rules(dns: dict) -> tuple[list[Finding], list[Check]]:
    if dns.get("failure") == "missing_program":
        return [], [
            Check(
                section.check_id(NAME, "dns"),
                "unsupported",
                "resolvectl isn't installed. Athena reads DNS settings only from "
                "systemd-resolved. Check yours with: cat /etc/resolv.conf",
            )
        ]
    if dns.get("failure"):
        return [], [
            Check(
                section.check_id(NAME, "dns"),
                "failed",
                f"`resolvectl status` failed ({dns['failure']}). systemd-resolved may not be in "
                "use. Check with: cat /etc/resolv.conf",
            )
        ]
    findings = []
    current = dns.get("current") or (dns.get("servers") or [None])[0]
    if current and current["place"] in ("router", "local", "carrier"):
        where = PLACES[current["place"]]
        findings.append(
            section.finding(
                "recon.dns.router",
                "resolver",
                "info",
                "likely",
                "Read from resolvectl status: the DNS server is a private address.",
                f"Your name lookups go to {where}",
                f"Saw: the DNS server is on {where}"
                + (" (most likely your router)." if current["place"] == "local" else ".")
                + "\nMeans: whoever runs it sees every name you look up, like each site you "
                "visit. At home that's you and your internet provider. On a public network "
                "it's whoever runs that network.\n"
                "Do: nothing at home. On a network you don't trust, use a VPN or encrypted DNS.",
                Action("check", "See your DNS servers", ("resolvectl", "dns")),
            )
        )
    elif current and current["place"] == "internet":
        who = current.get("owner") or "a public DNS service"
        findings.append(
            section.finding(
                "recon.dns.provider",
                "resolver",
                "info",
                "likely",
                f"Read from resolvectl status. {asn.CREDIT}.",
                f"Your name lookups go to {who}",
                f"Saw: the DNS server is on the internet, run by {who}.\n"
                "Means: that service sees every name you look up.\n"
                "Do: nothing, if you chose it. If you didn't, check your network settings.",
                Action("check", "See your DNS servers", ("resolvectl", "dns")),
            )
        )
    dot, dnssec = dns.get("dot", "unknown"), dns.get("dnssec", "")
    checks = [Check(section.check_id(NAME, "dns"), "ran")]
    if dot in ("off", "opportunistic"):
        how = "off" if dot == "off" else "only used when the server offers it, so it can fall back"
        findings.append(
            section.finding(
                "recon.dns.unencrypted",
                "dns-over-tls",
                "info",
                "certain",
                "Read from resolvectl status.",
                "Your name lookups aren't encrypted",
                f"Saw: DNS over TLS is {how}."
                + (f" DNSSEC, which checks answers aren't forged, is {dnssec}." if dnssec else "")
                + "\nMeans: anyone on the network path can read which names you look up, and "
                "change the answers. Most home setups are like this.\n"
                "Do: if you want it encrypted, choose a DNS service that offers DNS over TLS, "
                "like Quad9 or Cloudflare, since most routers don't. That service then sees your "
                "lookups instead. In /etc/systemd/resolved.conf, under [Resolve], set "
                "`DNS=9.9.9.9#dns.quad9.net` and `DNSOverTLS=yes`, then restart systemd-resolved. "
                "To undo, remove those two lines and restart it again.",
                Action(
                    "edit",
                    "Edit resolved's settings",
                    ("sudoedit", "/etc/systemd/resolved.conf"),
                    "system_change",
                    needs_root=True,
                ),
                Action(
                    "restart",
                    "Restart it",
                    ("sudo", "systemctl", "restart", "systemd-resolved"),
                    "system_change",
                    needs_root=True,
                ),
            )
        )
    elif dot == "unknown":
        checks.append(
            Check(
                section.check_id(NAME, "dns_over_tls"),
                "unsupported",
                "resolvectl didn't say whether DNS over TLS is on.",
            )
        )
    return findings, checks


# ---- The card


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    by_rule = Counter(finding.rule for finding in findings)
    if not by_rule and any(check.status == "failed" for check in checks):
        return ["Couldn't read connections"]
    summary = next((f for f in findings if f.rule == "recon.net.programs"), None)
    lines = [summary.title if summary else "No connections read"]
    everywhere = by_rule["recon.net.listens_everywhere"]
    worry = sum(
        1
        for f in findings
        if f.rule == "recon.net.listens_everywhere" and f.severity in ("medium", "high")
    )
    if everywhere:
        lines.append(
            f"{everywhere} listen{'s' if everywhere == 1 else ''} on every address"
            + (f", {worry} worth fixing" if worry else "")
        )
    else:
        lines.append("Nothing listens on every address")
    vpn = (
        "VPN leaks IPv6"
        if by_rule["recon.vpn.ipv6_outside"]
        else "VPN on"
        if by_rule["recon.vpn.on"]
        else "No VPN"
        if by_rule["recon.vpn.off"]
        else "VPN unknown"
    )
    dns = next((f for f in findings if f.rule in ("recon.dns.router", "recon.dns.provider")), None)
    where = dns.title.removeprefix("Your name lookups go to ") if dns else "unknown"
    lines.append(f"{vpn}. DNS: {where}")
    return lines


# ---- The live view. Nothing here is ever saved.


def live(data: dict) -> list[tuple[str, str, str, str]]:
    """Program, owner, remote address and port of each connection, from `collect(addresses=True)`.

    Shown on screen by `--watch`, and dropped when it stops.
    """
    found = set()
    for item in connected((data.get("sockets") or {}).get("items") or []):
        peer = item["peer"]
        found.add(
            (
                label(item),
                owner_label(peer),
                str(peer.get("address", "")),
                f"{item['proto']}/{peer['port']}",
            )
        )
    return sorted(found)


def changes(before: list[tuple], after: list[tuple]) -> tuple[list[tuple], list[tuple]]:
    """What started and stopped between two live views."""
    old, new = set(before), set(after)
    return sorted(new - old), sorted(old - new)
