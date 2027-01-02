"""What a packet capture says about a network, in plain words. Pure: same data, same result.

`tools/recon/packet_wire.py` reads the file and adds it up. This decides what's worth saying: a
password anyone could read, two machines claiming one address, a second router handing out
settings, a machine trying every door, lost packets, slow lookups, and who each device talks to.

A capture shows only what reached the machine that made it, for as long as it ran. So nothing here
says a network is fine, and each finding says what else could explain it. Names and addresses in a
capture are untrusted text.
"""

import statistics
from collections import Counter, defaultdict

from athena.contract import Action, Check, Finding
from athena.domains.recon import iot, known_exploited, network, section
from athena.domains.recon.network import called, text

TITLE = "Packet capture"
MOST = 8  # Findings of one kind.
SHOWN = 30  # Devices, each with its busiest contacts.
CHECK_NAMES = {
    "recon.packets.file": "the whole capture file",
    "recon.packets.hardware": "hardware addresses, and who claims which address",
    "recon.packets.lookups": "name lookups (DNS)",
    "recon.packets.starts": "how connections start",
}
STOPPED = {
    "packets": "It stopped at its limit of packets. The rest of the file wasn't read.",
    "time": "It stopped after a minute. The rest of the file wasn't read.",
    "damaged": "The file is cut short or damaged. Only the part before that was read.",
    "interrupted": "You stopped it. The rest of the file wasn't read.",
}


def _find(rule, subject, severity, confidence, basis, title, lines, *actions) -> Finding:
    return section.finding(
        f"recon.packets.{rule}", text(subject, 120) or "capture", severity, confidence, basis,
        title, "\n".join(lines), *actions, external=True,
    )  # fmt: skip


def _number(value: object) -> int:
    return value if type(value) is int and value > 0 else 0


def _rows(data: dict, key: str) -> list[dict]:
    rows = data.get(key)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _table(data: dict, key: str) -> dict:
    return data[key] if isinstance(data.get(key), dict) else {}


def size(count: float) -> str:
    for unit in ("bytes", "KB", "MB"):
        if count < 1000:
            return (
                f"{count:.0f} {unit}" if unit == "bytes" or count >= 10 else f"{count:.1f} {unit}"
            )
        count /= 1000
    return f"{count:.1f} GB"


def _ms(seconds: float) -> str:
    return f"{seconds * 1000:.0f} ms"


def _wait(value: float) -> str:
    return f"{value / 60:.0f} minutes" if value >= 120 else f"{value:.0f} seconds"


class _View:
    """The capture's devices and contacts, checked once, with a way to name each."""

    def __init__(self, data: dict):
        self.data = data
        hosts = {"hosts": _table(data, "hosts"), "gateway": str(data.get("gateway", ""))}
        found = network.devices({**hosts, "range": "0.0.0.0/0"})
        found += network.devices({**hosts, "range": "::/0"})
        # One device often has an IPv4 and a few IPv6 addresses. Its hardware address joins them.
        self.by_address: dict[str, dict] = {}
        by_mac: dict[str, dict] = {}
        self.devices: list[dict] = []
        for device in found:
            first = by_mac.setdefault(device["mac"], device) if device["mac"] else device
            self.by_address[device["address"]] = first
            if first is device:
                device["all"] = [device["address"]]
                self.devices.append(device)
            else:
                first["all"].append(device["address"])
        self.contacts = [
            c for c in _rows(data, "contacts")
            if isinstance(c.get("client"), str) and isinstance(c.get("server"), str)
        ]  # fmt: skip
        owners = _table(data, "owners")
        self.owners = {k: text(v, 40) for k, v in owners.items() if isinstance(v, str)}
        self.names = {c["server"]: text(c.get("name"), 80) for c in self.contacts if c.get("name")}

    def who(self, address: str) -> str:
        device = self.by_address.get(address)
        if device:
            return called(device)
        name, owner = self.names.get(address, ""), self.owners.get(address, "")
        if name:
            return name
        return f"{text(address, 45)} ({owner})" if owner else text(address, 45)

    def near(self, address: str) -> bool:
        return address in self.by_address


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    view = _View(data)
    findings = [
        *_logins(view), *_claims(view), *_dhcp(view), *_routers6(view), *_scans(view),
        *_tunnels(view), *_weak_tls(view), *_lookups(view), *_loss(view), *_unanswered(view),
        *_regular(view), *iot.findings(view.devices, called),
        *known_exploited.findings(view.devices, text(data.get("today", ""), 10)),
        *_devices(view), _delays(view), _summary(view),
    ]  # fmt: skip
    return _few([f for f in findings if f]), _checks(view)


def _few(findings: list[Finding]) -> list[Finding]:
    """At most MOST of each kind. A flood of the same one says no more than the first few."""
    count = Counter(f.rule for f in findings)
    seen: Counter = Counter()
    kept = []
    for f in findings:
        seen[f.rule] += 1
        if seen[f.rule] <= MOST or f.rule == "recon.packets.device":
            kept.append(f)
    more = {rule: n - MOST for rule, n in count.items() if n > MOST}
    more.pop("recon.packets.device", None)
    if more:
        lines = [f"  {n} more: {next(f.title for f in kept if f.rule == r)}" for r, n in
                 more.items()]  # fmt: skip
        kept.append(
            _find("more", "capture", "low", "certain", "Counted.", "There's more of the same",
                  ["Saw: these came up more often than is worth listing:", *lines])
        )  # fmt: skip
    return kept


def _checks(view: _View) -> list[Check]:
    data = view.data
    stopped = STOPPED.get(str(data.get("stopped", "")), "")
    checks = [Check("recon.packets.file", "failed" if stopped else "ran", stopped)]
    links = data.get("links") if isinstance(data.get("links"), list) else []
    hardware = bool({1} & set(links))
    checks.append(
        Check("recon.packets.hardware", "ran")
        if hardware
        else Check(
            "recon.packets.hardware",
            "skipped",
            "This capture was made on a VPN, or on all cards at once, so they aren't in it. "
            "Capture on one network card to check for address tricks.",
        )
    )
    checks.append(
        Check("recon.packets.lookups", "ran")
        if _table(data, "dns")
        else Check(
            "recon.packets.lookups",
            "skipped",
            "No plain lookups were in the capture. They may be encrypted, or saved from before.",
        )
    )
    began = any(c.get("waits") or c.get("silent") or c.get("refused") for c in view.contacts)
    checks.append(
        Check("recon.packets.starts", "ran")
        if began
        else Check(
            "recon.packets.starts", "skipped", "No connection started while it was recording."
        )
    )
    return checks


# ---- Security


def _logins(view: _View) -> list[Finding]:
    grouped: dict[tuple, list[dict]] = defaultdict(list)
    for row in _rows(view.data, "logins"):
        grouped[(str(row.get("server", "")), text(row.get("how"), 12))].append(row)
    found = []
    for (server, how), rows in grouped.items():
        clients = sorted({view.who(str(r.get("client", ""))) for r in rows})
        far = not view.near(server)
        times = sum(_number(r.get("times")) for r in rows)
        what = "a community name, which works as a password" if how == "SNMP" else "a login"
        found.append(
            _find(
                "password_clear",
                f"{server}/{how}",
                "high" if far else "medium",
                "certain" if how not in ("Telnet",) else "likely",
                "Read from the start of the connection. The password itself was dropped.",
                f"A password crossed the network unencrypted: {how} to {view.who(server)}",
                [
                    f"Saw: {', '.join(clients[:5])} sent {what} to {view.who(server)} with {how}"
                    + (f", {times} times." if times > 1 else "."),
                    "Means: everyone on the way could read it"
                    + (", across the internet." if far else ": here, anyone on this network."),
                    "Do: change that password once it's safe, and anywhere else you used it. "
                    + _SAFER.get(how, "Use the encrypted version of this service."),
                ],
            )
        )
    return found


_SAFER = {
    "HTTP": "Use the https address.",
    "FTP": "Use SFTP instead.",
    "Telnet": "Use SSH instead, and turn telnet off on that device.",
    "IMAP": "In the mail app, choose SSL/TLS (port 993).",
    "POP3": "In the mail app, choose SSL/TLS (port 995).",
    "SMTP": "In the mail app, choose SSL/TLS or STARTTLS.",
    "MQTT": "Turn on TLS on the broker (port 8883).",
    "SNMP": "Use SNMPv3, or turn SNMP off on that device.",
}


def _claims(view: _View) -> list[Finding]:
    """One address, two hardware addresses: a spoofer, or two machines set up alike."""
    found = []
    gateway = str(view.data.get("gateway", ""))
    claims = _table(view.data, "arp")
    holds: dict[str, list[str]] = defaultdict(list)  # Each machine's other addresses.
    for address, host in _table(view.data, "hosts").items():
        if isinstance(host, dict) and host.get("mac") and ":" not in address:
            holds[str(host["mac"])].append(address)
    for address, claim in claims.items():
        macs = claim.get("macs") if isinstance(claim, dict) else None
        if not isinstance(macs, dict) or len(macs) < 2:
            continue
        changes = _number(claim.get("changes"))
        # A spoofer claims another address too: its own.
        others = {mac: [a for a in holds.get(mac, []) if a != address] for mac in macs}
        known = [f"{text(mac, 17)} (also {', '.join(a[:2])})" if (a := others[mac]) else
                 text(mac, 17) for mac in macs]  # fmt: skip
        router = address == gateway
        serious = changes >= 2 and (router or any(others.values()))
        found.append(
            _find(
                "address_claimed_twice",
                address,
                "high" if serious and router else "medium" if changes >= 2 else "low",
                "possible",
                "Two hardware addresses said they have the same IP address.",
                f"{"The router's address" if router else text(address, 45)} is claimed by "
                f"{len(macs)} machines",
                [
                    f"Saw: {text(address, 45)} was claimed by {' and '.join(known)}. "
                    f"It changed {changes} times.",
                    "Means: if it keeps changing, either someone is putting themselves between "
                    "you and it (ARP spoofing), or two devices were given the same address. One "
                    "change can be normal: a laptop moving from cable to Wi-Fi, a new phone with "
                    "an old one's address, or Wi-Fi boxes that answer for others.",
                    "Do: check which device has each hardware address. If you don't know one, "
                    "don't log in to anything here until you've found it.",
                ],
                Action("run", "See who this machine thinks has it now", ("ip", "neigh", "show")),
            )
        )
    return found


def _dhcp(view: _View) -> list[Finding]:
    servers = _table(view.data, "dhcp_servers")
    if len(servers) < 2:
        return []
    names = [view.who(s) for s in servers]
    return [
        _find(
            "two_dhcp",
            ",".join(sorted(servers)),
            "medium",
            "likely",
            "More than one machine answered requests for an address.",
            f"{len(servers)} machines hand out network settings",
            [
                f"Saw: {', '.join(names[:6])} each offered devices an address.",
                "Means: a home network has one, the router. A second one can send devices to the "
                "wrong router or to lookups someone else controls. Often it's just a second "
                "router plugged in, or a virtual machine host.",
                "Do: find the one you don't expect. If it's your own second router, set it to "
                "access point mode.",
            ],
        )
    ]


def _routers6(view: _View) -> list[Finding]:
    macs = defaultdict(list)
    for address, row in _table(view.data, "routers6").items():
        macs[row.get("mac") if isinstance(row, dict) else ""].append(address)
    if len(macs) < 2:
        return []
    return [
        _find(
            "two_ipv6_routers",
            ",".join(sorted(map(str, macs))),
            "medium",
            "possible",
            "More than one machine announced itself as an IPv6 router.",
            f"{len(macs)} machines say they're the IPv6 router",
            [
                f"Saw: {', '.join(view.who(a[0]) for a in list(macs.values())[:6])}.",
                "Means: devices believe these at once, and send their IPv6 traffic there. A smart "
                "home hub (Thread) does this normally, for its own small network.",
                "Do: check you know each of them.",
            ],
        )
    ]


def _scans(view: _View) -> list[Finding]:
    found = []
    for client, places in _table(view.data, "tried").items():
        places = {s: p for s, p in places.items() if isinstance(p, list)}
        most = max(places, key=lambda s: len(places[s]), default="")
        doors = len(places.get(most, []))
        ports = Counter(port for p in places.values() for port in p)
        common, reach = ports.most_common(1)[0] if ports else (0, 0)
        near = [s for s in places if view.near(s)]
        # A browser opens many places on 443, so only machines nearby, or odd ports, count.
        wide = reach >= 20 and (common not in (80, 443) or len(near) >= 20)
        if doors < 15 and not wide:
            continue
        saw = (
            f"{view.who(client)} tried {doors} ports on {view.who(most)}"
            if doors >= 15
            else f"{view.who(client)} tried port {common} on {reach} machines"
        )
        found.append(
            _find(
                "door_knocking",
                client,
                "medium",
                "likely",
                "Counted from the connections it tried to open.",
                saw,
                [
                    f"Saw: {saw}.",
                    "Means: that's how a scan looks. If you or a tool of yours ran one, such as "
                    "Athena or nmap, this is it. If not, that machine may be hacked and looking "
                    "for others.",
                    "Do: if nobody ran a scan, take that machine off the network, and check what "
                    "runs on it.",
                ],
            )
        )
    sweeps = {a: n for a, n in _table(view.data, "sweeps").items() if _number(n) >= 50}
    gateway = view.data.get("gateway")
    for address, count in sweeps.items():
        if address == gateway or any(f.subject == address for f in found):
            continue
        found.append(
            _find(
                "looking_around", address, "low", "likely", "Counted from its address requests.",
                f"{view.who(address)} looked for {count} addresses on this network",
                [
                    f"Saw: it asked who has each of {count} addresses.",
                    "Means: it was listing the devices here. Scanners, some TVs and network apps "
                    "do this.",
                    "Do: nothing if you know why. Otherwise, find out what runs on it.",
                ],
            )
        )  # fmt: skip
    return found


def _tunnels(view: _View) -> list[Finding]:
    found = []
    for row in _rows(view.data, "odd_names"):
        count, long = _number(row.get("count")), _number(row.get("long"))
        if long < 30 or long < count * 0.5:
            continue
        client, domain = str(row.get("client", "")), text(row.get("domain"), 80)
        found.append(
            _find(
                "hidden_in_lookups", f"{client}/{domain}", "medium", "possible",
                "Many different long names under one domain.",
                f"{view.who(client)} may be hiding data in lookups of {domain}",
                [
                    f"Saw: {count} different names under {domain}, {long} of them very long.",
                    "Means: this is how data is smuggled out through DNS. Antivirus and some "
                    "delivery networks also look up long names, so it isn't proof.",
                    f"Do: find the program on {view.who(client)} that uses {domain}, and check "
                    "you trust it.",
                ],
            )
        )  # fmt: skip
    return found


def _weak_tls(view: _View) -> list[Finding]:
    old = [r for r in _rows(view.data, "tls") if r.get("version") in ("SSL 3.0", "TLS 1.0",
                                                                      "TLS 1.1")]  # fmt: skip
    if not old:
        return []
    lines = {f"  {view.who(str(r['client']))} to {view.who(str(r['server']))}: {r['version']}"
             for r in old}  # fmt: skip
    return [
        _find(
            "old_encryption",
            ",".join(sorted({str(r["server"]) for r in old})),
            "low",
            "certain",
            "The version the server chose.",
            f"{len(lines)} {'connection uses' if len(lines) == 1 else 'connections use'} "
            "outdated encryption",
            [
                "Saw: these agreed on a version that was retired in 2021:",
                *sorted(lines)[:10],
                "Means: it still hides the contents from most people, but has known weaknesses. "
                "Old devices and old servers are usually why.",
                "Do: update the older side. If it's a device with no updates left, plan to replace "
                "it.",
            ],
        )
    ]


# ---- Trouble


def _lookups(view: _View) -> list[Finding]:
    found = []
    for server, row in _table(view.data, "dns").items():
        if not isinstance(row, dict):
            continue
        asked, silent, failed = (_number(row.get(k)) for k in ("asked", "silent", "failed"))
        waits = [w for w in row.get("waits") or [] if isinstance(w, int | float)]
        middle = statistics.median(waits) if waits else 0
        name = view.who(server)
        if asked >= 10 and silent + failed >= max(3, asked * 0.1):
            title = f"{name} fails {100 * (silent + failed) // asked}% of name lookups"
            saw = f"{asked} lookups, {silent} with no answer and {failed} refused or failed."
        elif len(waits) >= 10 and middle >= 0.15:
            title = f"Name lookups through {name} are slow, {_ms(middle)} each"
            saw = f"{len(waits)} answers, half of them slower than {_ms(middle)}."
        else:
            continue
        found.append(
            _find(
                "lookups", server, "low", "certain", "Counted from questions and their answers.",
                title,
                [
                    f"Saw: {saw}",
                    "Means: every new page waits for this first, so the internet feels slow or "
                    "broken even when the line is fine.",
                    "Do: restart the router if it's the one answering. If it stays slow, try "
                    "another lookup service in its settings.",
                ],
                Action("run", "See which lookup services this machine uses",
                       ("resolvectl", "status")),
            )
        )  # fmt: skip
    return found


def _rate(rows: list[dict]) -> tuple[int, int]:
    return sum(_number(r.get("data")) for r in rows), sum(_number(r.get("resent")) for r in rows)


def _loss(view: _View) -> list[Finding]:
    far = [c for c in view.contacts if not view.near(c["server"])]
    near = [c for c in view.contacts if view.near(c["server"])]
    (sent, again), (sent_near, again_near) = _rate(far), _rate(near)
    total, resent = sent + sent_near, again + again_near
    if total < 300 or resent / total < 0.03:
        return []
    lines = [f"Saw: {resent} of {total} packets were sent again, or arrived out of order "
             f"({100 * resent / total:.0f}%)."]  # fmt: skip
    if sent >= 200 and sent_near >= 200:
        a, b = again / sent, again_near / sent_near
        lines.append(f"  To the internet: {100 * a:.0f}%. Inside your network: {100 * b:.0f}%.")
        where = (
            "it happens inside your network too, so suspect the Wi-Fi or a cable here"
            if b >= 0.03
            else "your own network is clean, so suspect the line, the provider or the far end"
        )
    else:
        where = "there isn't enough traffic of both kinds to tell where it happens"
    worst = sorted(view.contacts, key=lambda c: -_number(c.get("resent")))[:3]
    lines += [f"  {view.who(c['client'])} to {view.who(c['server'])}: {_number(c.get('resent'))}"
              for c in worst if _number(c.get("resent"))]  # fmt: skip
    lines += [
        f"Means: some packets get lost on the way, and each loss costs a wait. Here, {where}.",
        "Do: capture again next to the router, or on a cable, and compare.",
    ]
    return [
        _find("loss", "capture", "medium" if resent / total >= 0.1 else "low", "likely",
              "Counted from sequence numbers. Some captures reorder packets by themselves.",
              f"{100 * resent / total:.0f}% of packets had to be sent again", lines)
    ]  # fmt: skip


def _unanswered(view: _View) -> list[Finding]:
    scanners = set(_table(view.data, "tried"))
    lost: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
    for c in view.contacts:
        tried = _number(c.get("count"))
        if c.get("proto") != "tcp" or c["client"] in scanners or not tried:
            continue
        for index, key in enumerate(("silent", "refused")):
            if _number(c.get(key)) == tried and tried >= 3:
                lost[(c["client"], c["server"], c.get("port"))][index] = tried
    if not lost:
        return []
    lines = []
    for (client, server, port), (silent, refused) in list(lost.items())[:10]:
        how = f"{silent} tries, no answer" if silent else f"{refused} tries, all refused"
        lines.append(f"  {view.who(client)} to {view.who(server)}, port {port}: {how}")
    return [
        _find(
            "no_answer", ",".join(f"{c}>{s}:{p}" for c, s, p in list(lost)[:5]), "low", "certain",
            "Counted from connections that never opened.",
            f"{len(lost)} {'place never answers' if len(lost) == 1 else 'places never answer'}",
            [
                "Saw:", *lines,
                "Means: no answer usually means a firewall, or a machine that's off. Refused means "
                "the machine is there and the service isn't.",
                "Do: if something isn't working, start with these.",
            ],
        )
    ]  # fmt: skip


# ---- Who talks to what


def _regular(view: _View) -> list[Finding]:
    """Contacts that come like clockwork."""
    grouped: dict[tuple, list[float]] = defaultdict(list)
    for c in view.contacts:
        if not view.near(c["server"]) and isinstance(c.get("starts"), list):
            place = view.names.get(c["server"]) or c["server"]
            starts = [s for s in c["starts"] if isinstance(s, int | float)]
            grouped[(c["client"], place, c.get("port"))] += starts
    lines, subjects = [], []
    for (client, place, port), starts in grouped.items():
        starts.sort()
        gaps = [b - a for a, b in zip(starts, starts[1:], strict=False)]
        if len(gaps) < 6 or port == 123:
            continue
        middle = statistics.median(gaps)
        close = sum(abs(g - middle) <= 0.1 * middle for g in gaps)
        if middle >= 5 and close >= 0.8 * len(gaps):
            lines.append(
                f"  {view.who(client)} to {view.who(place)}, port {port}: every {_wait(middle)}, "
                f"{len(starts)} times"
            )
            subjects.append(f"{client}>{place}:{port}")
    if not lines:
        return []
    return [
        _find(
            "clockwork", ",".join(subjects[:5]), "info", "likely",
            "The gaps between connections are almost equal.",
            f"{len(lines)} {'contact comes' if len(lines) == 1 else 'contacts come'} on a timer",
            [
                "Saw:", *lines[:10],
                "Means: a program checks in on a timer. Updates, chat and smart devices all do. "
                "So does malware asking for orders.",
                "Do: check you recognise each place. On this machine, athena recon connections "
                "names the program.",
            ],
        )
    ]  # fmt: skip


def _devices(view: _View) -> list[Finding]:
    talk: dict[str, Counter] = defaultdict(Counter)
    up: Counter = Counter()
    for c in view.contacts:
        device = view.by_address.get(c["client"])
        if not device:
            continue
        amount = _number(c.get("up")) + _number(c.get("down"))
        talk[device["address"]][view.who(c["server"])] += amount
        up[device["address"]] += _number(c.get("up"))
    hosts = _table(view.data, "hosts")

    def moved(device: dict) -> int:
        rows = [hosts[a] for a in device["all"] if isinstance(hosts.get(a), dict)]
        return sum(_number(r.get("sent")) + _number(r.get("got")) for r in rows)

    order = sorted(view.devices, key=moved, reverse=True)
    # Addresses only asked about, which never spoke, aren't devices.
    order = [d for d in order if d["mac"] or talk.get(d["address"]) or d["ports"]]
    found = []
    for device in order[:SHOWN]:
        kind = network.KINDS.get(device["kind"], ("device",))[0]
        kind = device["what"] or kind
        lines = [f"Saw: {size(moved(device))} to and from it."]
        if device["mac"]:
            maker = device["maker"] or ("a random address" if device["random_mac"] else "")
            lines.append(f"  Hardware address {device['mac']}" + (f" ({maker})" if maker else ""))
        if device["models"]:
            lines.append(f"  Model: {'; '.join(device['models'])}")
        if device["ports"]:
            lines.append(f"  Answered on ports: {', '.join(map(str, device['ports'][:20]))}")
        places = talk.get(device["address"], Counter())
        for place, amount in places.most_common(8):
            lines.append(f"  Talked to {place}: {size(amount)}")
        if len(places) > 8:
            lines.append(f"  and {len(places) - 8} more places")
        why = f", because {'; '.join(device['why'][:2])}" if device["why"] else ""
        lines.append(f"Means: {device['confidence']} a {kind}{why}. This is a guess.")
        found.append(
            _find(
                "device", device["mac"] or device["address"], "info", device["confidence"],
                "From its hardware address, what it announced, and what it connected to.",
                f"{called(device)}: {kind}, {len(places)} "
                f"{'place' if len(places) == 1 else 'places'}", lines,
            )
        )  # fmt: skip
    if len(order) > SHOWN:
        found.append(
            _find("more_devices", "capture", "info", "certain", "Counted.",
                  f"{len(order) - SHOWN} quieter devices aren't shown",
                  ["Saw: only the busiest are listed."])
        )  # fmt: skip
    return found


def _delays(view: _View) -> Finding | None:
    waits = {"the internet": [], "devices here": []}
    for c in view.contacts:
        place = "devices here" if view.near(c["server"]) else "the internet"
        waits[place] += [w for w in c.get("waits") or [] if isinstance(w, int | float)]
    lines, worst = [], 0.0
    for place, values in waits.items():
        if len(values) >= 5:
            values.sort()
            middle, slow = statistics.median(values), values[int(len(values) * 0.9)]
            lines.append(f"  To {place}: usually {_ms(middle)}, and 1 in 10 took {_ms(slow)} or "
                         f"more ({len(values)} connections)")  # fmt: skip
            worst = max(worst, middle / (0.25 if place == "the internet" else 0.05))
    if not lines:
        return None
    return _find(
        "delays", "capture", "low" if worst >= 1 else "info", "certain",
        "From each connection's first packet to its answer.",
        "Connections open slowly" if worst >= 1 else "How fast connections open",
        ["Saw:", *lines,
         "Means: under 50 ms feels instant. Over 250 ms, every click waits. Delay inside your own "
         "network points to the Wi-Fi."],
    )  # fmt: skip


def _summary(view: _View) -> Finding:
    data = view.data
    count, seconds = _number(data.get("packets")), data.get("seconds") or 0
    mix = {text(k, 40): _number(v) for k, v in _table(data, "mix").items()}
    total = sum(mix.values()) or 1
    lines = [f"Saw: {count} packets, {size(_number(data.get('bytes')))}, over {seconds} seconds."]
    for kind, amount in sorted(mix.items(), key=lambda i: -i[1])[:8]:
        if amount * 100 >= total:
            lines.append(f"  {100 * amount // total}% {kind}")
    if odd := _number(data.get("odd")):
        lines.append(f"  {odd} packets couldn't be read.")
    if dropped := _number(data.get("dropped")):
        lines.append(
            f"  {dropped} times there was too much to remember, so small details are gone."
        )
    lines.append(
        "Means: this is only what reached the machine that recorded it. On Wi-Fi that's its own "
        "traffic, and what's sent to everyone."
    )
    if view.owners:
        from athena.domains.recon import asn

        lines.append(f"{asn.CREDIT}. They can be wrong.")
    return _find("summary", "capture", "info", "certain", "Counted from the file.",
                 f"{count} packets from {len(view.devices)} nearby addresses", lines)  # fmt: skip


# ---- The picture's data


def _site(name: str) -> str:
    """news.cdn.example.com as example.com, so one service is one place."""
    labels = name.split(".")
    if len(labels) < 3 or labels[-1].isdigit():
        return name
    short = len(labels[-1]) == 2 and len(labels[-2]) <= 3  # Like co.uk.
    return ".".join(labels[-3:] if short else labels[-2:])


def talk(data: dict) -> dict:
    """Each device with the places it talked to, busiest first, for `talk_svg`.

    `open` is True when part of it was plain web or an old login, which anyone on the way can read.
    """
    view = _View(data)
    found: dict[str, dict] = {}
    for c in view.contacts:
        device = view.by_address.get(c["client"])
        if not device:
            continue
        server = c["server"]
        if view.near(server):
            place = called(view.by_address[server])
        elif name := view.names.get(server):
            place = _site(name)
        else:
            place = view.owners.get(server) or text(server, 45)
        kind = device["what"] or network.KINDS.get(device["kind"], ("device",))[0]
        kind += " (a guess)" if device["confidence"] == "possible" and device["why"] else ""
        row = found.setdefault(
            device["address"], {"name": called(device), "kind": kind, "bytes": 0, "places": {}}
        )
        amount = _number(c.get("up")) + _number(c.get("down"))
        link = row["places"].setdefault(place, {"bytes": 0, "open": False})
        row["bytes"] += amount
        link["bytes"] += amount
        link["open"] |= c.get("kind") in ("http", "plain")
    return {"devices": sorted(found.values(), key=lambda d: (-d["bytes"], d["name"]))}
