"""`athena recon network listen`: what devices on your network announce, without asking them.

Smart plugs, TVs, printers and phones tell everyone on the network they're there, every few seconds
or minutes. This only waits and reads that. It opens sockets on the announcement ports, never sends
to a device, and remembers nothing. It runs in the foreground and ends by itself.

Joining a multicast group makes the kernel send one small group message (IGMP), which tells the
router to pass those announcements on. That's said in the result. An announcement's own address for
a description is never opened.

Only devices in a range the person added are kept. Anything from outside it is counted and dropped.
"""

import ipaddress
import selectors
import socket
import time
from collections.abc import Callable

from athena.domains.recon import network
from athena.tools.recon import iot_wire, lan_scan, lan_wire

MIN_SECONDS, SECONDS, MAX_SECONDS = 10, 60, 600
MAX_HEARD = 20_000  # Packets read in all, so a flood can't keep it busy.
# What's listened to: (step, multicast group or "" for broadcasts, port).
PLACES = (
    ("hear_mdns", *lan_scan.MDNS),
    ("hear_ssdp", *lan_scan.SSDP),
    ("hear_wsd", *lan_scan.WSD),
    ("hear_shelly", *iot_wire.COIOT),
    *(("hear_tuya", "", port) for port in iot_wire.TUYA_PORTS),
    *(("hear_programs", "", port) for port in iot_wire.PROGRAM_PORTS),
)


def _open(
    group: str, port: int, local: str, broadcast: str, make_socket: Callable
) -> socket.socket:
    sock = make_socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        # Shared with this machine's own services, such as Avahi, which keep getting theirs.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setblocking(False)
        # Bound to the group or broadcast address, so packets meant for this machine never arrive.
        sock.bind((group or broadcast, port))
        if group:
            joined = socket.inet_aton(group) + socket.inet_aton(local)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, joined)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    except OSError:
        sock.close()
        raise
    return sock


def listen(
    item: dict,
    local: dict,
    seconds: int = SECONDS,
    *,
    make_socket: Callable = socket.socket,
    neighbours: Callable[[str], dict] = network.neighbours,
    makers: Callable[[set], dict] = network.makers,
    clock: Callable[[], float] = time.monotonic,
    progress: Callable[[str], None] = lambda message: None,
) -> dict:
    """Wait and read announcements. Returns the same plain data a scan does, for `network`."""
    range_ = ipaddress.ip_network(item["range"])
    face = next((f for f in local.get("interfaces", []) if f["name"] == item.get("interface")), {})
    own = [a for a in face.get("addresses", []) if ipaddress.ip_address(a) in range_]
    if not own or range_.version != 4:
        raise lan_scan.Refused(
            f"This machine has no IPv4 address in {item['range']} right now, so there's nothing to "
            "hear there."
        )
    gateway = local.get("gateways", {}).get(item.get("interface", ""), "")
    data = {
        "range": item["range"],
        "interface": item.get("interface", ""),
        "self": own,
        "gateway": gateway if gateway and ipaddress.ip_address(gateway) in range_ else "",
        "today": time.strftime("%Y-%m-%d"),
        "hosts": {},
        "steps": {},
        "outside": 0,
        "packets": 0,
        "stopped": "",
    }
    started = clock()
    with selectors.DefaultSelector() as selector:
        try:
            # 255.255.255.255 and the range's own broadcast address are both used.
            for step, group, port in PLACES:
                _join(data, selector, step, group, port, own[0], range_, make_socket)
            progress(f"Listening for {seconds} seconds. Ctrl+C stops early and keeps the rest.")
            _hear(data, selector, range_, started + seconds, clock)
        except KeyboardInterrupt:
            data["stopped"] = "interrupted"
        finally:
            for key in list(selector.get_map().values()):
                key.fileobj.close()
    data["seconds"] = round(clock() - started)
    lan_scan.name_makers(data, neighbours, makers)
    return data


def _join(data, selector, step, group, port, local, range_, make_socket) -> None:
    worked, problem = False, ""
    targets = [""] if group else ["255.255.255.255", str(range_.broadcast_address)]
    for broadcast in targets:
        try:
            sock = _open(group, port, local, broadcast, make_socket)
        except OSError as exc:
            problem = problem or (exc.strerror or "it was refused")
            continue
        selector.register(sock, selectors.EVENT_READ, (step, port))
        worked = True
    if worked:
        data["steps"][step] = {"status": "ran"}
    else:
        reason = f"Port {port} couldn't be listened on: {problem}. Another program may be using it."
        data["steps"].setdefault(step, {"status": "failed", "reason": reason})


def _hear(data, selector, range_, end: float, clock) -> None:
    if not selector.get_map():
        return
    while (left := end - clock()) > 0 and data["packets"] < MAX_HEARD:
        for key, _events in selector.select(min(left, 0.5)):
            try:
                packet, source = key.fileobj.recvfrom(lan_wire.MAX_PACKET)
            except OSError:
                continue
            data["packets"] += 1
            address = source[0]
            if address in data["self"]:
                continue
            if ipaddress.ip_address(address) not in range_:
                data["outside"] += 1
                continue
            step, port = key.data
            keep(data["hosts"].setdefault(address, {"ports": []}), step, port, packet)
    if data["packets"] >= MAX_HEARD:
        data["stopped"] = "flood"


def keep(host: dict, step: str, port: int, packet: bytes) -> None:
    """Add what one announcement says to its device. Junk adds nothing but that it was heard."""
    if step == "hear_mdns":
        _keep_mdns(host, packet)
    elif step == "hear_ssdp":
        if said := iot_wire.notify(packet):
            upnp = host.setdefault("upnp", {"device_types": []})
            kind = said.get("nt", "")
            types = upnp["device_types"]
            if kind and not kind.startswith("uuid:") and kind not in types and len(types) < 10:
                types.append(kind)
            if "InternetGatewayDevice" in kind:
                upnp["igd"] = True
    elif step == "hear_wsd":
        wsd = host.setdefault("wsd", {"types": [], "names": []})
        for match in lan_wire.wsd_matches(packet):
            for name in ("types", "names"):
                wsd[name] = list(dict.fromkeys([*wsd[name], *match[name]]))[:20]
    elif step == "hear_shelly":
        if said := iot_wire.coiot(packet):
            host["identity"] = said
    elif step == "hear_tuya":
        if said := iot_wire.tuya(packet):
            host["identity"] = said
    elif step == "hear_programs":
        programs = host.setdefault("programs", [])
        name = iot_wire.PROGRAM_PORTS.get(port, "")
        if name and name not in programs:
            programs.append(name)


def _keep_mdns(host: dict, packet: bytes) -> None:
    asks = host.setdefault("asks_for", [])
    for kind in lan_wire.dns_asked(packet):
        if kind not in asks and len(asks) < 8:
            asks.append(kind)
    records = lan_wire.dns_records(packet)
    if records:
        merged = host.setdefault("mdns", lan_scan.empty_mdns())
        lan_scan.merge_mdns(merged, lan_wire.mdns_info(records))
