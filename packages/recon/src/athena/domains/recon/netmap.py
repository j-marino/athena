"""The map: this machine, its home network, its Bluetooth and the internet, as one tree.

The owner asked to "visualise network relationships, including Bluetooth devices, so I can view
it in the terminal". `merge` joins three graphs that already exist, and `rows` and `lines` draw
the result as a tree:

- `network.graph` (a scan) or `network.graph_from_memory` (earlier scans): the router and the
  devices on the home network.
- `radio.bluetooth_graph` (a search) or `radio.bluetooth_memory_graph` (the owner's memory): this
  computer's adapter and the devices near it.
- `connections.graph`: the organisations this machine talks to, by owner name only.

Everything here is pure: plain data in, plain data out, no clock and no reading. The map never
holds a hardware address or a remote address. Hardware addresses are only used to put findings
on the right node, then dropped, and any that slipped into a finding's text are taken out.
Device names show only when a person asked for them (`names`), apart from their own labels.
All text from devices is untrusted: it's cleaned with `sanitize`, and drawn as `Text(...)`, never
as markup.
"""

import re
import shlex
from collections.abc import Iterable
from dataclasses import dataclass

from rich.text import Text

from athena.contract import Finding
from athena.core.sanitize import sanitize, strip_ansi
from athena.domains.recon import asn, bluetooth, network

SCHEMA = "athena.recon-map/1"

# Network kinds, in groups a person thinks in. Each device's own line still names its kind.
NET_GROUPS = (
    ("Phones and tablets", ("phone",)),
    ("TVs, streamers and speakers", ("tv", "speaker", "console")),
    ("Computers and storage", ("computer", "nas")),
    ("Smart home, cameras and printers (IoT)", ("smart_home", "camera", "printer")),
    ("Other and unknown", ("router", "unknown")),
)
BT_GROUPS = (
    ("Phones and tablets", (*sorted(bluetooth.PHONE_LIKE), "tablet")),
    ("Headphones, speakers and car audio", ("headphones", "apple_headphones", "speaker")),
    ("Headphones, speakers and car audio", ("fast_pair", "car")),
    ("Watches and fitness", ("watch", "fitness", "health", "glasses")),
    ("Computers", ("computer", "windows")),
    ("TVs and media players", ("tv", "media", "apple_tv")),
    ("Tags and Find My signals", ("find_my", "tag", "beacon")),
    ("Keyboards, mice and controllers", ("input", "gaming")),
)
OTHER = "Other and unknown"
# What a finding is called on the node it concerns. Only these, so a mark is always short.
NETWORK_MARKS = {
    "recon.network.upnp_igd": "UPnP",
    "recon.network.camera_open": "camera open",
    "recon.network.telnet": "telnet open",
    "recon.network.plain_web": "plain HTTP",
    "recon.network.mqtt": "MQTT open",
    "recon.network.unknown_maker": "maker not listed",
    "recon.network.port_open": "port open from outside",
    "recon.network.waiting": "waiting to be set up",
    "recon.network.no_password": "no password",
    "recon.network.risky_port": "risky port open",
    "recon.network.known_exploited": "on the exploited list",
}
INTERNET_MARKS = {
    "recon.vpn.ipv6_outside": "IPv6 goes around the VPN",
    "recon.net.plain_text": "unencrypted connection",
}
MACHINE_MARKS = {
    "recon.net.new_route": "new network route",
    "recon.net.unknown_owner": "sockets with no owner",
}
WIFI_MARKS = {
    "recon.wifi.twin": "a twin of your Wi-Fi nearby",
    "recon.wifi.yours": "your Wi-Fi's security",
}
SEVERITY_ORDER = ("high", "medium", "low", "info")
MAX_PER_GROUP = 30  # Lines in one group before "and N more", so a busy street stays readable.
MAX_ORGANISATIONS = 15
_MAC = re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")

# How each note says to get what's missing. The Recon page passes its own keys instead.
CLI_HINTS = {
    "network": "athena recon map --scan",
    "bluetooth": "athena recon map --scan",
    "names": "add --names",
}
PAGE_HINTS = {
    "network": "press s on this page",
    "bluetooth": "press b on this page",
    "names": "press n",
}


def clean(value: object, cap: int = 80) -> str:
    """Untrusted text made safe to show: one line, no control characters, no hardware address."""
    if not isinstance(value, str):
        return ""
    text = " ".join(sanitize(strip_ansi(value)).split())
    return _MAC.sub("(hardware address)", text)[:cap]


# ---- Merging. Pure.


def merge(
    networks: Iterable[dict] = (),
    bluetooth_graph: dict | None = None,
    connections_graph: dict | None = None,
    *,
    findings: dict[str, list[Finding]] | None = None,
    seen: dict[str, int] | None = None,
    scope: Iterable[str] = (),
    bluetooth_state: dict | None = None,
    names: bool = False,
    hints: dict[str, str] | None = None,
) -> dict:
    """One graph from the three, with findings on the nodes they concern.

    - `networks`: graphs from `network.graph` or `network.graph_from_memory`, one per range.
    - `bluetooth_graph`: from `radio.bluetooth_graph` or `radio.bluetooth_memory_graph`.
    - `connections_graph`: from `connections.graph`.
    - `findings`: by section, "network", "connections" and "radio".
    - `seen`: how many scans remembered each hardware address, for a fresh scan's devices.
    - `scope`: the ranges the person added, so the map can say what's missing.
    - `bluetooth_state`: `state` (like "Bluetooth is on"), `present` (a radio exists),
      `paired` and `connected` (counts from Bluetooth's own list),
      `remembering` (memory is on), `remembered` and `again` (device counts in the memory).

    Returns `{"schema", "nodes", "edges", "notes", "sources"}`. Each node has `id`, `type`,
    `label`, `under` (the groups it's drawn in), `facts` (short words for its line), `marks`
    (findings on it) and `details` (lines to show when it's chosen).
    """
    hints = {**CLI_HINTS, **(hints or {})}
    findings = findings or {}
    seen = seen or {}
    scope = list(scope)
    networks = [g for g in networks if isinstance(g, dict)]
    conn = connections_graph if isinstance(connections_graph, dict) else {"read": False}
    state = bluetooth_state or {}
    nodes: list[dict] = []
    edges: list[dict] = []
    notes: list[str] = []
    sources = {"network": "none", "bluetooth": "none", "connections": "none"}

    machine = _node("this", "machine", "This machine")
    nodes.append(machine)
    machine_marks(machine, findings.get("connections", []))

    # ---- The router, and the home network behind it.
    link = conn.get("link") or {}
    routed = bool(conn.get("read")) and bool(link.get("device"))
    router = None
    if networks or routed:
        router = _node("router", "router", "Router")
        router["kind"] = "router"
        if conn.get("gateway_maker"):
            router["maker"] = clean(conn["gateway_maker"], 60)
        nodes.append(router)
        how = link.get("how") or "link"
        words = f"{how} ({link['device']})" if link.get("device") else "your default route"
        edges.append({"from": "this", "to": "router", "link": words})
    home: list[dict] = []
    by_key = _network_findings(findings.get("network", []))
    for graph in networks:
        sources["network"] = "memory" if graph.get("from_memory") else "scan"
        hub = next((n for n in graph.get("nodes", []) if n.get("role") == "router"), None)
        if hub is not None and router is not None:
            _fill_network(router, hub, by_key, seen, names, graph)
        for raw in graph.get("nodes", []):
            if raw.get("role") == "device":
                node = _node(f"net{len(home) + 1}", "device", "")
                _fill_network(node, raw, by_key, seen, names, graph)
                node["under"] = [_network_group(node["kind"])]
                home.append(node)
    if router is not None:
        if router.get("maker") and not any(f == router["maker"] for f in router["facts"]):
            router["facts"].insert(0, router["maker"])
        _router_marks(router, findings.get("radio", []))
        # Grouped by kind, each group in a fixed order, devices in address order inside it.
        titles = [title for title, _kinds in NET_GROUPS]
        home.sort(key=lambda n: titles.index(n["under"][0]))
        for node in home:
            nodes.append(node)
            edges.append({"from": "router", "to": node["id"], "link": "same network"})

    # ---- Notes on the network.
    if not scope:
        notes.append(
            "No network scan yet: your scope is empty. If this is your own network, add its "
            "range with athena recon network scope add RANGE, then run athena recon network "
            "scan."
        )
    elif not networks:
        notes.append(
            "No network scan yet: run athena recon network scan, or "
            f"{hints['network']}. Athena asks first, every time."
        )
    elif sources["network"] == "memory":
        last = max((clean(g.get("last_scan"), 10) for g in networks), default="")
        scans = sum(int(g.get("scans") or 0) for g in networks)
        notes.append(
            f"Network devices are from your earlier scans ({scans} so far"
            + (f", the last on {last}" if last else "")
            + "). Athena remembers no ports or services, so those and the findings show after "
            f"a new scan: {hints['network']}."
        )
    if not conn.get("read"):
        why = clean(conn.get("why"), 80) or "not read"
        notes.append(
            f"Couldn't read this machine's connections ({why}), so the internet branch is empty."
        )
    elif not routed:
        notes.append("No default route, so this machine isn't on a network right now.")

    # ---- The internet, through the router.
    if conn.get("read"):
        sources["connections"] = "read"
        _internet(nodes, edges, conn, findings.get("connections", []), router)
        if not conn.get("owner_names") and any(
            n.get("place") == "internet" for n in conn.get("nodes", [])
        ):
            notes.append(f"Owner names need the DB-IP owner database: {asn.install_hint()}.")

    # ---- Bluetooth.
    present = state.get("present", True)
    adapter = _node("bluetooth", "adapter", "Bluetooth")
    words = clean(state.get("state"), 60).removeprefix("Bluetooth is ").removeprefix("Bluetooth: ")
    adapter["facts"] = [words or "couldn't check"]
    if state.get("paired") or state.get("connected"):
        adapter["facts"].append(
            f"{int(state.get('paired') or 0)} paired, {int(state.get('connected') or 0)} connected"
        )
    if state.get("remembering"):
        adapter["facts"].append(
            f"remembering {_plural(int(state.get('remembered') or 0), 'device')}, "
            f"{int(state.get('again') or 0)} seen more than once"
        )
    _adapter_marks(adapter, findings.get("radio", []))
    nodes.append(adapter)
    edges.append({"from": "this", "to": "bluetooth", "link": "radio"})
    bt = bluetooth_graph if isinstance(bluetooth_graph, dict) else {}
    devices = [n for n in bt.get("nodes", []) if n.get("type") == "device"]
    links = {e.get("target"): e.get("link") for e in bt.get("edges", [])}
    if bt.get("searched"):
        sources["bluetooth"] = "search"
    elif bt.get("from_memory"):
        sources["bluetooth"] = "memory"
    near = [
        _bluetooth_node(f"bt{index}", raw, links.get(raw.get("id"), "nearby"))
        for index, raw in enumerate(devices, start=1)
    ]
    # Connected or paired first, then grouped by kind. Strongest first inside a group, as the
    # search and the memory already order them.
    sections = ["Connected or paired", "Only nearby", "Remembered"]
    kinds = list(dict.fromkeys([title for title, _k in BT_GROUPS] + [OTHER]))
    near.sort(key=lambda n: (sections.index(n["under"][0]), kinds.index(n["under"][1])))
    for node in near:
        nodes.append(node)
        edges.append({"from": "bluetooth", "to": node["id"], "link": node["link"]})
    if not present:
        notes.append("No Bluetooth radio was found, so there's no Bluetooth branch.")
    elif sources["bluetooth"] == "none":
        if state.get("remembering"):
            notes.append(
                "Bluetooth memory is on, but holds no devices yet. Search with athena recon "
                f"radio --bluetooth-scan, or {hints['bluetooth']}."
            )
        else:
            notes.append(
                "Bluetooth memory is off, and there was no search this time, so no Bluetooth "
                f"devices are shown. Search with {hints['bluetooth']} (it asks first), or "
                "turn on "
                "remembering with athena recon radio remember on."
            )
    elif sources["bluetooth"] == "memory":
        notes.append(
            "Bluetooth devices are from your memory "
            f"({_plural(int(bt.get('searches') or 0), 'search', 'searches')}). Whether each one "
            "is connected or paired shows after a new search."
        )
    if not names and (home or near):
        notes.append(
            "Names that devices gave about themselves are hidden, so each shows as its kind. "
            f"To show them, {hints['names']}. Your own labels always show."
        )
    for node in nodes:
        node.pop("has_name", None)
        node["marks"].sort(key=lambda m: SEVERITY_ORDER.index(m["severity"]))
    return {"schema": SCHEMA, "nodes": nodes, "edges": edges, "notes": notes, "sources": sources}


def _node(node_id: str, kind: str, label: str) -> dict:
    return {
        "id": node_id,
        "type": kind,
        "label": label,
        "under": [],
        "facts": [],
        "marks": [],
        "details": [],
    }


def _plural(count: int, word: str, many: str = "") -> str:
    return f"{count} {word if count == 1 else many or word + 's'}"


def _some(items: list[str], most: int, between: str) -> str:
    """The first few, then how many more: "80 443 +2"."""
    more = f" +{len(items) - most}" if len(items) > most else ""
    return between.join(items[:most]) + more


def _network_group(kind: str) -> str:
    return next((title for title, kinds in NET_GROUPS if kind in kinds), OTHER)


def _bluetooth_group(kind: str) -> str:
    return next((title for title, kinds in BT_GROUPS if kind in kinds), OTHER)


def _network_findings(found: list[Finding]) -> dict[str, list[Finding]]:
    """Findings by each hardware or network address they name, for marking nodes."""
    keyed: dict[str, list[Finding]] = {}
    for finding in found:
        if finding.rule not in NETWORK_MARKS or finding.severity == "info":
            continue
        # A subject is one or more addresses, or a port and its addresses.
        for part in re.split(r"[,\s]+", str(finding.subject)):
            keyed.setdefault(part.strip().casefold(), []).append(finding)
    return keyed


def _mark(finding: Finding, text: str) -> dict:
    return {
        "sign": "!!" if finding.severity == "high" else "!",
        "text": text,
        "severity": finding.severity,
        "title": clean(finding.title, 120),
        "rule": finding.rule,
    }


def _finding_details(finding: Finding) -> list[str]:
    """A finding's title, what it says, and its commands, with no hardware address."""
    word = {"high": "FIX SOON", "medium": "FIX", "low": "NOTE", "info": "INFO"}.get(
        finding.severity, "NOTE"
    )
    lines = [f"{word}: {clean(finding.title, 160)}"]
    lines += [clean(line, 400) for line in finding.detail.splitlines() if line.strip()]
    for action in finding.actions:
        command = shlex.join(action.argv)
        if not _MAC.search(command):
            lines.append(f"  $ {clean(command, 300)}")
    return lines


def _fill_network(node: dict, raw: dict, by_key, seen, names: bool, graph: dict) -> None:
    kind = raw.get("kind") if raw.get("kind") in network.KINDS else "unknown"
    own = clean(raw.get("own_label"), 60)
    given = clean(raw.get("label"), 60)
    address = clean(raw.get("address"), 45)
    # A scan's label falls back to the address; memory's to the kind. Neither is a name.
    has_name = bool(given) and given not in (own, address, network.KINDS[kind][0])
    # What it says it is, like "smart lock", is better than its kind.
    kind_word = clean(raw.get("what"), 40) or network.KINDS[kind][0]
    if node["type"] != "router":
        node["label"] = f'"{own}"' if own else (given if names and has_name else kind_word)
    elif own:
        node["label"] = f'Router "{own}"'
    node["kind"] = kind
    node["kind_text"] = kind_word
    node["has_name"] = has_name and not own
    facts = []
    if node["type"] != "router" and (own or (names and has_name)):
        facts.append(kind_word)
    maker = clean(raw.get("maker"), 40) or node.get("maker", "")
    if maker:
        node["maker"] = maker
        facts.append(maker)
    confidence = raw.get("confidence")
    if confidence == "possible" and kind != "unknown":
        facts.append("a guess")
    if address and not graph.get("from_memory"):
        node["address"] = address
        facts.append(address)
    ports = [p for p in raw.get("ports") or [] if isinstance(p, int)]
    services = [s for s in raw.get("services") or [] if isinstance(s, str)]
    node["ports"], node["services"] = ports, services
    if ports:
        facts.append("ports " + _some([str(p) for p in ports], 8, " "))
    if services:
        short = [clean(s, 40).removeprefix("_").split("._")[0] for s in services]
        facts.append("offers " + _some(short, 4, " "))
    mac = str(raw.get("mac") or "").casefold()
    count = raw.get("seen") if graph.get("from_memory") else seen.get(mac)
    if isinstance(count, int) and count > 0:
        node["seen"] = count
        facts.append(f"seen in {_plural(count, 'scan')}")
    if raw.get("new"):
        node["new"] = True
    node["facts"] = facts
    sure = {"likely": ", likely", "possible": ", a guess"}.get(str(confidence), "")
    details = [node["label"], f"What it is: {kind_word}{sure}"]
    if maker:
        details.append(f"Maker: {maker}")
    if address and not graph.get("from_memory"):
        details.append(f"Address on your network: {address}")
    if ports:
        details.append("Open ports: " + ", ".join(map(str, ports)))
    if services:
        details.append("Services (mDNS): " + ", ".join(clean(s, 40) for s in services))
    if node.get("seen"):
        details.append(f"Seen in {_plural(node['seen'], 'scan')}")
    if graph.get("from_memory"):
        last = clean(raw.get("last_seen"), 10)
        details.append(
            "From your earlier scans" + (f", last seen {last}" if last else "") + ". A new "
            "scan shows its ports and services."
        )
    for key in {mac, address.casefold()} - {""}:
        for finding in by_key.get(key, []):
            if all(m["rule"] != finding.rule for m in node["marks"]):
                node["marks"].append(_mark(finding, NETWORK_MARKS[finding.rule]))
                details += _finding_details(finding)
    node["details"] = node["details"] + details


def machine_marks(machine: dict, found: list[Finding]) -> None:
    """Connections findings about this machine itself: what listens, and odd routes."""
    worth = [
        f
        for f in found
        if f.rule == "recon.net.listens_everywhere" and f.severity in ("medium", "high")
    ]
    everywhere = sum(1 for f in found if f.rule == "recon.net.listens_everywhere")
    if everywhere:
        machine["facts"].append(f"{everywhere} programs listen on every address")
    if worth:
        names = ", ".join(clean(f.title.split(" listens")[0], 30) for f in worth[:3])
        machine["marks"].append(_mark(worth[0], f"reachable from your network: {names}"))
        for finding in worth:
            machine["details"] += _finding_details(finding)
    for finding in found:
        if finding.rule in MACHINE_MARKS and finding.severity != "info":
            machine["marks"].append(_mark(finding, MACHINE_MARKS[finding.rule]))
            machine["details"] += _finding_details(finding)


def _router_marks(router: dict, found: list[Finding]) -> None:
    for finding in found:
        if finding.rule in WIFI_MARKS and finding.severity != "info":
            router["marks"].append(_mark(finding, WIFI_MARKS[finding.rule]))
            router["details"] += _finding_details(finding)


def _adapter_marks(adapter: dict, found: list[Finding]) -> None:
    for finding in found:
        if finding.rule == "recon.bt.radio" and finding.severity != "info":
            adapter["marks"].append(_mark(finding, "discoverable"))
            adapter["details"] += _finding_details(finding)


def _internet(nodes, edges, conn: dict, found: list[Finding], router: dict | None) -> None:
    places = [p for p in conn.get("nodes", []) if isinstance(p, dict)]
    internet = _node("internet", "internet", "Internet")
    out = [p for p in places if p.get("place") == "internet"]
    total = sum(int(p.get("connections") or 0) for p in out)
    owners = sum(1 for p in out if p.get("owned"))
    internet["facts"] = (
        [f"{_plural(total, 'connection')} to {_plural(owners, 'organisation')}"]
        if total
        else ["no connections right now"]
    )
    for finding in found:
        if finding.rule in INTERNET_MARKS and finding.severity != "info":
            internet["marks"].append(_mark(finding, INTERNET_MARKS[finding.rule]))
            internet["details"] += _finding_details(finding)
    parent = "router" if router is not None else "this"
    nodes.append(internet)
    edges.append({"from": parent, "to": "internet", "link": "internet"})
    for number, place in enumerate(out[:MAX_ORGANISATIONS], start=1):
        node = _place_node(f"org{number}", "organisation", place)
        nodes.append(node)
        edges.append({"from": "internet", "to": node["id"], "link": "connections"})
    if len(out) > MAX_ORGANISATIONS:
        more = len(out) - MAX_ORGANISATIONS
        internet["facts"].append(f"{more} more: athena recon connections")
    # Connections that stay at home: to the router itself, or to devices on your network.
    for place in places:
        if place.get("place") in ("router", "local", "carrier"):
            node = _place_node(f"place:{place['place']}", "place", place)
            target = "internet" if place["place"] == "carrier" else parent
            nodes.append(node)
            edges.append({"from": target, "to": node["id"], "link": "connections"})
    if router is not None:
        router["details"].append("Every connection out to the internet goes through your router.")


def _place_node(node_id: str, kind: str, place: dict) -> dict:
    label = clean(place.get("label"), 60) or "unknown owner"
    if kind == "place":
        label = "This machine talks to " + label
    node = _node(node_id, kind, label)
    count = int(place.get("connections") or 0)
    programs = [clean(p, 40) for p in place.get("programs") or []]
    node["connections"] = count
    node["programs"] = programs
    node["facts"] = [_plural(count, "connection")]
    if programs:
        node["facts"].append(_some(programs, 3, ", "))
    node["details"] = [
        f"{label}: {_plural(count, 'connection')} right now",
        "Programs: " + (", ".join(programs) or "unknown"),
        "Owner names come from DB-IP.com, so a name is likely, not certain. Addresses are "
        "never kept: athena recon connections --watch shows them live.",
    ]
    return node


def _bluetooth_node(node_id: str, raw: dict, link: str) -> dict:
    code = raw.get("kind") if raw.get("kind") in bluetooth.KINDS else "unknown"
    own = clean(raw.get("own_label"), 60)
    label = clean(raw.get("label"), 60)
    kind_word = bluetooth.KINDS[code].removeprefix("probably ")
    has_name = bool(label) and label not in (own, kind_word)
    node = _node(node_id, "bluetooth", f'"{own}"' if own else label or kind_word)
    node["kind"] = code
    node["kind_text"] = bluetooth.KINDS[code]
    node["has_name"] = False
    link = link if link in ("connected", "paired", "nearby", "remembered") else "nearby"
    node["link"] = link
    section = {
        "connected": "Connected or paired",
        "paired": "Connected or paired",
        "nearby": "Only nearby",
    }.get(link, "Remembered")
    node["under"] = [section, _bluetooth_group(code)]
    facts = []
    if own or has_name:
        facts.append(kind_word)
    maker = clean(raw.get("maker"), 40)
    if maker and maker.casefold() not in node["label"].casefold():
        facts.append(maker)
    signal = raw.get("signal") if raw.get("signal") in bluetooth.NEARNESS else "unknown"
    rssi = raw.get("rssi") if isinstance(raw.get("rssi"), int) else None
    if signal != "unknown":
        word = bluetooth.NEARNESS[signal]
        if link == "remembered":
            word = f"strongest {word}"
        facts.append(f"{word} ({rssi} dBm)" if rssi is not None else word)
    if link in ("connected", "paired"):
        facts.append(link)
    count = raw.get("seen")
    if isinstance(count, int) and count > 0:
        facts.append(f"seen in {_plural(count, 'search', 'searches')}")
    if link == "remembered" and raw.get("now") is False:
        facts.append("not in the last search")
    if raw.get("address") == "private":
        facts.append("its address changes")
    node["facts"] = facts
    node["signal"], node["rssi"], node["seen"] = signal, rssi, count
    node["new"] = bool(raw.get("new"))
    node["details"] = [
        f"{node['label']}: {bluetooth.KINDS[code]}",
        *([f"Maker: {maker}"] if maker else []),
        f"Signal: {bluetooth.NEARNESS[signal]}"
        + (f", {rssi} dBm" if rssi is not None else "")
        + ". "
        + bluetooth.NEARNESS_HELP,
        {
            "connected": "Connected to this computer.",
            "paired": "Paired with this computer, not connected now.",
            "nearby": "Only heard nearby: not paired with this computer.",
            "remembered": "From your Bluetooth memory.",
        }[link],
    ]
    if isinstance(count, int) and count > 0:
        node["details"].append(f"Seen in {_plural(count, 'search', 'searches')}.")
    if raw.get("grouping") == "possible":
        node["details"].append("Possibly the same device each time: its address changes.")
    return node


# ---- Drawing. Pure: the same map always draws the same lines.


@dataclass(frozen=True)
class Row:
    """One line of the tree, before wrapping: its guides, its words and the node it shows."""

    first: str  # The guides before the words.
    rest: str  # The guides for a wrapped line, and for the lines under it.
    body: Text
    node: str  # A node id, or "group:..." for a heading.
    depth: int


GUIDES = {True: ("├─ ", "└─ ", "│  ", "   "), False: ("|- ", "`- ", "|  ", "   ")}
STYLES = {
    "machine": "bold",
    "router": "bold cyan",
    "adapter": "bold blue",
    "internet": "bold green",
    "organisation": "green",
    "place": "green",
    "group": "bold",
}
GROUP_STYLES = {
    "Phones and tablets": "magenta",
    "TVs, streamers and speakers": "yellow",
    "TVs and media players": "yellow",
    "Computers and storage": "blue",
    "Computers": "blue",
    "Smart home, cameras and printers (IoT)": "green",
    "Headphones, speakers and car audio": "yellow",
    "Watches and fitness": "cyan",
    "Tags and Find My signals": "cyan",
    "Keyboards, mice and controllers": "blue",
}
MARK_STYLES = {"high": "bold red", "medium": "red", "low": "yellow", "info": "dim"}


def _children(graph: dict) -> dict[str, list[dict]]:
    by_id = {n["id"]: n for n in graph.get("nodes", [])}
    found: dict[str, list[dict]] = {}
    for edge in graph.get("edges", []):
        child = by_id.get(edge.get("to"))
        if child is not None:
            found.setdefault(edge.get("from"), []).append({**child, "_link": edge.get("link")})
    return found


def _body(node: dict, unicode: bool) -> Text:
    dot = " · " if unicode else " - "
    style = STYLES.get(node["type"], "")
    if node["type"] in ("device", "bluetooth"):
        style = GROUP_STYLES.get(node["under"][-1] if node["under"] else "", "")
    body = Text()
    link = node.get("_link")
    if node["type"] == "router" and link:
        body.append(clean(link, 40), "dim")
        body.append(" ── " if unicode else " -- ", "dim")
    body.append(clean(node["label"], 70), style)
    # What needs a look comes straight after the name, so a narrow screen still shows it.
    if node.get("new"):
        body.append("  * new", "bold")
    for mark in node.get("marks", []):
        body.append("  ")
        body.append(f"{mark['sign']} {clean(mark['text'], 60)}", MARK_STYLES[mark["severity"]])
    for fact in node.get("facts", []):
        body.append(dot, "dim")
        body.append(clean(fact, 80), "dim" if fact.startswith("seen in") else "")
    return body


def rows(graph: dict, unicode: bool = True) -> list[Row]:
    """The tree as rows, with group headings like "Phones and tablets (3)" between."""
    tee, last_tee, bar, gap = GUIDES[unicode]
    children = _children(graph)
    root = next((n for n in graph.get("nodes", []) if n["type"] == "machine"), None)
    if root is None:
        return []
    out: list[Row] = []

    def items_of(level: int, members: list[dict]) -> list[tuple]:
        """Children at one level of grouping: a heading per group, then plain nodes."""
        plain, groups = [], {}
        for child in members:
            under = child.get("under") or []
            if len(under) > level:
                groups.setdefault(under[level], []).append(child)
            else:
                plain.append(child)
        # Groups of devices first, then this machine's own connections, then the internet.
        items: list[tuple] = [("group", (title, grouped)) for title, grouped in groups.items()]
        items += [("node", child) for child in plain if child["type"] != "internet"]
        items += [("node", child) for child in plain if child["type"] == "internet"]
        return items

    def walk(items: list[tuple], guides: str, depth: int, parent: str, path: list[str]) -> None:
        for index, (what, item) in enumerate(items):
            last = index == len(items) - 1
            first = guides + (last_tee if last else tee)
            below = guides + (gap if last else bar)
            if what == "group":
                title, grouped = item
                inside = [*path, title]
                head = Text(f"{title} ({len(grouped)})", STYLES["group"])
                sub = items_of(len(inside), grouped)
                key = f"group:{parent}:{'/'.join(inside)}"
                out.append(Row(first, below + (bar if sub else gap), head, key, depth))
                shown = sub[:MAX_PER_GROUP]
                if len(sub) > MAX_PER_GROUP:
                    shown.append(("more", (len(sub) - MAX_PER_GROUP, parent)))
                walk(shown, below, depth + 1, parent, inside)
            elif what == "more":
                count, owner = item
                where = "radio devices" if owner == "bluetooth" else "network devices"
                words = Text(f"and {count} more: athena recon {where}", "dim")
                out.append(Row(first, below, words, f"more:{owner}", depth))
            else:
                kids = items_of(0, children.get(item["id"], []))
                body = _body(item, unicode)
                out.append(Row(first, below + (bar if kids else gap), body, item["id"], depth))
                walk(kids, below, depth + 1, item["id"], [])

    top = items_of(0, children.get("this", []))
    out.append(Row("", bar if top else gap, _body(root, unicode), root["id"], 0))
    walk(top, "", 1, "this", [])
    return out


def _wrap(body: Text, width: int, later: int | None = None) -> list[Text]:
    """Word-wrap one row's words, keeping their styles. `later` is the width after the first."""
    plain = body.plain
    first, later = max(10, width), max(10, later if later is not None else width)
    pieces, start = [], 0
    while len(plain) - start > (width := first if not pieces else later):
        cut = plain.rfind(" ", start, start + width + 1)
        if cut <= start:
            pieces.append((start, start + width))
            start += width
            continue
        pieces.append((start, cut))
        start = cut + 1
        while start < len(plain) and plain[start] == " ":
            start += 1
    pieces.append((start, len(plain)))
    return [body[a:b] for a, b in pieces]


def row_lines(row: Row, width: int) -> list[Text]:
    """One row wrapped to `width`, its later lines under the guides that continue the tree."""
    pieces = _wrap(row.body, width - len(row.first), width - len(row.rest))
    return [_joined(row.first if n == 0 else row.rest, piece) for n, piece in enumerate(pieces)]


def lines(graph: dict, width: int = 80, unicode: bool = True) -> list[Text]:
    """The whole map as lines no wider than `width`: a summary, the tree, notes and a legend."""
    out = _wrap(summary(graph), width)
    out.append(Text(""))
    for row in rows(graph, unicode):
        out += row_lines(row, width)
    notes = graph.get("notes") or []
    if notes:
        out.append(Text(""))
        for note in notes:
            for number, piece in enumerate(_wrap(Text(clean(note, 400)), width - 2)):
                out.append(_joined("- " if number == 0 else "  ", piece, ""))
    out.append(Text(""))
    for line in legend(unicode):
        for number, piece in enumerate(_wrap(line, width - 2)):
            out.append(piece if number == 0 else _joined("  ", piece, ""))
    return out


def _joined(guides: str, piece: Text, style: str = "dim") -> Text:
    """Guides then words, each keeping its own style. `Text + Text` would spread the first's."""
    line = Text()
    line.append(guides, style)
    line.append_text(piece)
    return line


def summary(graph: dict) -> Text:
    nodes = graph.get("nodes", [])
    network_count = sum(1 for n in nodes if n["type"] == "device")
    bt_count = sum(1 for n in nodes if n["type"] == "bluetooth")
    orgs = sum(1 for n in nodes if n["type"] == "organisation")
    marks = sum(len(n.get("marks", [])) for n in nodes)
    sources = graph.get("sources", {})
    net_from = {"memory": " (remembered)", "scan": " (scanned now)"}.get(sources.get("network"), "")
    bt_from = {"memory": " (remembered)", "search": " (searched now)"}.get(
        sources.get("bluetooth"), ""
    )
    text = Text()
    text.append("Map: ", "bold")
    text.append(
        f"{_plural(network_count, 'device')} on your network{net_from}, "
        f"{_plural(bt_count, 'Bluetooth device')}{bt_from}, "
        f"{_plural(orgs, 'organisation')} on the internet"
    )
    if marks:
        text.append(f". {_plural(marks, 'thing')} to look at, marked !", "bold")
    return text


def legend(unicode: bool = True) -> list[Text]:
    dot = "·" if unicode else "-"
    return [
        Text("Legend:", "bold"),
        Text("  ! worth a look, with what it is. !! means soon. * new since the last scan."),
        Text(f"  {dot} separates facts. Bluetooth signal: near, in the room or farther away."),
        Text("  Colours only repeat what the words say."),
    ]


def details(graph: dict, node_id: str) -> list[str]:
    """What to show when a node or group heading is chosen."""
    nodes = graph.get("nodes", [])
    node = next((n for n in nodes if n["id"] == node_id), None)
    if node is not None:
        found = [clean(line, 400) for line in node.get("details", [])]
        if found:
            return found
        facts = "; ".join(clean(f, 120) for f in node.get("facts", []))
        return [clean(node["label"], 80) + (f": {facts}" if facts else "")]
    if node_id.startswith("group:"):
        _tag, parent, joined = node_id.split(":", 2)
        path = joined.split("/")
        members = [
            n
            for n in nodes
            if (n.get("under") or [])[: len(path)] == path and _parent(graph, n["id"]) == parent
        ]
        return [f"{' / '.join(path)}: {_plural(len(members), 'device')}"] + [
            "- " + clean(m["label"], 60) + "".join(f", {clean(f, 60)}" for f in m["facts"])
            for m in members[:60]
        ]
    return []


def _parent(graph: dict, node_id: str) -> str:
    return next((e["from"] for e in graph.get("edges", []) if e.get("to") == node_id), "")
