"""Public: what the internet sees of this connection. Judged here, looked up elsewhere.

This module stays pure (docs/recon-plan.md section 7). The lookup lives only in
`tools/recon/public.py`, runs only when a person asks that time, and hands its answer to
`collect(fetched=...)`. `collect` adds one local read, the tunnel interfaces from `ip link`, so
`judge` can say whether the address looks like the VPN's. The public address is shown and dropped:
`athena recon public` has no option to save a snapshot, and nothing here writes anything.

What was fetched is untrusted. `judge` checks every field again, so a snapshot made by hand, or a
lookup that half worked, gives `failed` checks and never a wrong finding.
"""

import ipaddress
import json
import re

from athena.contract import Action, Check, Finding
from athena.core.sanitize import sanitize
from athena.domains.recon import section
from athena.safety import probe

NAME = "public"
TITLE = "Public"
HOST = "stat.ripe.net"
LINKS = ("ip", "-d", "-j", "link", "show")
FAMILIES = (("ipv4", "IPv4"), ("ipv6", "IPv6"))
COMMERCIAL = (
    "RIPEstat is free and needs no account. The RIPE NCC asks anyone using it for a business to "
    "get in touch with them first."
)
# Words in an owner's name that mean a data centre, a cloud or a VPN company, rather than a home or
# mobile provider. A guess from a name, so findings built on it say "possible".
_HOSTING = re.compile(
    r"\b(hosting|host|datacenter|data center|datacentre|data centre|cloud|server|servers|vps|"
    r"colo|colocation|vpn|proxy|m247|datacamp|cdn77|digitalocean|linode|akamai|vultr|choopa|"
    r"hetzner|ovh|leaseweb|contabo|scaleway|amazon|aws|microsoft|azure|oracle|cloudflare|"
    r"fastly|mullvad|proton|31173|nordvpn|surfshark|expressvpn|packethub|tzulo|zenlayer|"
    r"hostinger|ionos|kamatera|upcloud|netcup|psychz|quadranet|gcore|g-core)\b",
    re.IGNORECASE,
)
# A virtual machine's network card is a "tun" device too, but of type "tap", so that's left out.
_TUNNEL_NAMES = re.compile(r"(wg|tun|tailscale|proton|mullvad|nordlynx)[0-9a-z_-]*")


def collect(fetched: dict | None = None) -> dict:
    """Contacts nothing. Given what `tools/recon/public.py` fetched, adds the tunnel interfaces."""
    if fetched is None:
        return {"looked_up": False}
    result = probe.run(LINKS)
    return {
        "looked_up": True,
        "lookup": fetched,
        "links": {"ok": result.ok, "failure": result.failure, "stdout": result.stdout},
    }


def tunnels(links: object) -> list[dict] | None:
    """Tunnel interfaces that are up, from `ip -d -j link show`. None if it couldn't be read."""
    if not isinstance(links, dict) or not links.get("ok"):
        return None
    try:
        data = json.loads(links.get("stdout") or "")
    except ValueError:
        return None
    if not isinstance(data, list):
        return None
    found = []
    for link in data:
        if not isinstance(link, dict) or not isinstance(link.get("ifname"), str):
            continue
        info = link.get("linkinfo") if isinstance(link.get("linkinfo"), dict) else {}
        kind = info.get("info_kind") if isinstance(info.get("info_kind"), str) else ""
        extra = info.get("info_data") if isinstance(info.get("info_data"), dict) else {}
        name = sanitize(link["ifname"])[:30]
        flags = link.get("flags") if isinstance(link.get("flags"), list) else []
        tunnel = kind == "wireguard" or (kind == "tun" and extra.get("type", "tun") == "tun")
        if kind != "tun" and _TUNNEL_NAMES.fullmatch(name):
            tunnel = True
        if tunnel and "UP" in flags:
            found.append({"name": name, "kind": kind})
    return found


def looks_hosted(holder: str) -> bool:
    return bool(_HOSTING.search(holder))


def _address(value: object) -> str:
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else ""
    except ValueError:
        return ""


def _owner(value: object, address: str) -> dict | None:
    """The owner part of one family's answer, checked again. None if it isn't usable."""
    if not isinstance(value, dict) or value.get("status") != "ok":
        return None
    try:
        network = ipaddress.ip_network(value.get("prefix"), strict=False)
    except (TypeError, ValueError):
        return None
    if ipaddress.ip_address(address) not in network:
        return None
    asns = []
    for item in value.get("asns") if isinstance(value.get("asns"), list) else []:
        if isinstance(item, dict) and isinstance(item.get("asn"), int) and item["asn"] > 0:
            holder = item.get("holder") if isinstance(item.get("holder"), str) else ""
            asns.append({"asn": item["asn"], "holder": " ".join(sanitize(holder).split())[:200]})
    block = value.get("block") if isinstance(value.get("block"), str) else ""
    return {"prefix": str(network), "asns": asns, "block": sanitize(block)[:200]}


def _reason(value: object, fallback: str) -> str:
    if isinstance(value, dict) and isinstance(value.get("reason"), str) and value["reason"]:
        return sanitize(value["reason"])[:300]
    return fallback


def _holders(owner: dict) -> str:
    named = [f"AS{item['asn']} {item['holder']}".strip() for item in owner["asns"]]
    return ", ".join(named) or "no network that announces it"


AGAIN = Action(
    "recon.public.again", "Look again", ("athena", "recon", "public"), needs_network=True
)
ROUTE = {
    "ipv4": Action("recon.public.route4", "See which interface IPv4 uses", ("ip", "route")),
    "ipv6": Action("recon.public.route6", "See which interface IPv6 uses", ("ip", "-6", "route")),
}


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    if not isinstance(data, dict) or not data.get("looked_up"):
        return [], [
            Check(
                section.check_id(NAME),
                "skipped",
                f"Not looked up. It only runs when you ask, because it contacts {HOST}: run "
                "'athena recon public', or press p on the Recon page.",
            )
        ]
    lookup = data.get("lookup") if isinstance(data.get("lookup"), dict) else {}
    families = lookup.get("families") if isinstance(lookup.get("families"), dict) else {}
    findings: list[Finding] = []
    checks: list[Check] = []
    seen: dict[str, tuple[str, dict | None]] = {}
    for family, label in FAMILIES:
        found = families.get(family)
        address = _address(found.get("address")) if isinstance(found, dict) else ""
        if not address or found.get("status") != "ok":
            fallback = f"{HOST} didn't send back an {label} address Athena could use."
            reason = _reason(found, fallback)
            if family == "ipv6":
                reason += " Many connections have no IPv6, and that's normal."
            checks.append(Check(section.check_id(NAME, family), "failed", reason))
            continue
        checks.append(Check(section.check_id(NAME, family), "ran"))
        owner = _owner(found.get("owner"), address)
        seen[family] = (address, owner)
        findings.append(_address_finding(family, label, address))
        if owner is None:
            reason = _reason(found.get("owner"), f"{HOST} didn't say who owns {address}.")
            checks.append(Check(section.check_id(NAME, f"{family}_owner"), "failed", reason))
        else:
            checks.append(Check(section.check_id(NAME, f"{family}_owner"), "ran"))
            findings.append(_owner_finding(family, label, address, owner))
        findings += _reverse(family, label, address, found.get("reverse"), checks)
    if seen:
        findings += _vpn(seen, tunnels(data.get("links")), checks)
    findings.append(_sent(lookup, bool(seen)))
    return findings, checks


def _address_finding(family: str, label: str, address: str) -> Finding:
    return section.finding(
        "recon.public.address",
        family,
        "info",
        "certain",
        f"{HOST} reported the address this connection came from",
        f"Websites see your {label} address as {address}",
        f"Saw: {HOST} saw this connection come from {address}.\n"
        "Means: every site and service you use sees this address, unless a VPN or proxy carries "
        "your traffic. At home it's usually your router's address, shared by every device on "
        "your network, and your provider may change it from time to time.\n"
        "Do: nothing. This is normal. If you'd rather sites didn't see it, a VPN replaces it with "
        "the VPN's address. Look again after connecting to check it worked.",
        AGAIN,
    )


def _owner_finding(family: str, label: str, address: str, owner: dict) -> Finding:
    names = _holders(owner)
    block = f" It's part of the larger block {owner['block']}." if owner["block"] else ""
    return section.finding(
        "recon.public.owner",
        family,
        "info",
        "certain",
        f"{HOST}'s routing data for {owner['prefix']}",
        f"Your {label} address belongs to {names}",
        f"Saw: {address} is in the network {owner['prefix']}, announced by {names}.{block}\n"
        "Means: an AS (autonomous system) is one organisation's piece of the internet. Anyone who "
        "sees your address can look up the same thing, so sites can tell which provider you use "
        "and often roughly which country or region you're in.\n"
        "Do: nothing. If the owner isn't who you expected, like a company you've never heard of, "
        "check whether a VPN, proxy or work network is carrying your traffic.",
    )


def _reverse(family, label, address, found, checks) -> list[Finding]:
    check = section.check_id(NAME, f"{family}_reverse_dns")
    status = found.get("status") if isinstance(found, dict) else None
    if status == "none":
        checks.append(Check(check, "ran"))
        return []
    name = found.get("name") if status == "ok" and isinstance(found.get("name"), str) else ""
    if not name:
        reason = _reason(found, "Athena couldn't ask your DNS server for the address's name.")
        checks.append(Check(check, "failed", reason))
        return []
    checks.append(Check(check, "ran"))
    name = sanitize(name)[:253]
    return [
        section.finding(
            "recon.public.reverse_dns",
            family,
            "info",
            "certain",
            "your DNS server's answer for the address's reverse name",
            f"Your {label} address has the name {name}",
            f"Saw: your DNS server says {address} is called {name}.\n"
            "Means: this is the address's reverse DNS name, set by whoever owns the address. "
            "Providers' names often include the provider, the kind of line, and sometimes the "
            "town, so anyone with your address can read these hints too.\n"
            "Do: nothing. You can't change it yourself. If it names a place, remember sites can "
            "see that much.",
        )
    ]


def _vpn(seen: dict, found: list[dict] | None, checks: list[Check]) -> list[Finding]:
    """Compare who owns the address with whether a VPN interface is up."""
    if found is None:
        checks.append(
            Check(
                section.check_id(NAME, "vpn"),
                "failed",
                "Couldn't read this machine's network interfaces, so Athena can't say whether a "
                "VPN is carrying this traffic. Check yourself: ip -brief link",
            )
        )
        return []
    checks.append(Check(section.check_id(NAME, "vpn"), "ran"))
    names = ", ".join(sorted({link["name"] for link in found}))
    results = []
    for family, (address, owner) in seen.items():
        label = dict(FAMILIES)[family]
        if owner is None or not owner["asns"]:
            continue
        holders = _holders(owner)
        hosted = any(looks_hosted(item["holder"]) for item in owner["asns"])
        if found and not hosted:
            results.append(
                section.finding(
                    "recon.vpn.not_used",
                    family,
                    "medium",
                    "possible",
                    "a tunnel interface is up, and the owner's name doesn't look like a VPN's",
                    f"Your VPN may not be carrying your {label} traffic",
                    f"Saw: a VPN or tunnel interface is up ({names}), but {HOST} saw {address}, "
                    f"which belongs to {holders}. That name doesn't look like a VPN or hosting "
                    "company.\n"
                    "Means: if you expected the VPN to hide your address, sites may be seeing "
                    "your real one. Some VPNs only carry some traffic on purpose (split "
                    "tunnelling), and some providers have names Athena doesn't know, so this is "
                    "a guess from a name.\n"
                    "Do: check your VPN app says it's connected, then look again. The route list "
                    "shows which interface carries traffic: the 'default' line should name the "
                    "VPN's interface.",
                    ROUTE[family],
                    AGAIN,
                )
            )
        elif hosted:
            using = f"A VPN or tunnel interface is up ({names}), so" if found else "No VPN is"
            means = (
                "this is most likely your VPN's address, so sites see the VPN, not your provider."
                if found
                else "running on this machine, so this may be a VPN on your router, a proxy, a "
                "work or school network, or a phone hotspot. Some sites block or question "
                "addresses like this."
            )
            results.append(
                section.finding(
                    "recon.public.hosting",
                    family,
                    "info",
                    "possible",
                    "the owner's name looks like a data centre, cloud or VPN company",
                    f"Your {label} address looks like a VPN or hosting network",
                    f"Saw: {address} belongs to {holders}, which sounds like a data centre, cloud "
                    "or VPN company rather than a home or mobile provider.\n"
                    f"Means: {using} {means}\n"
                    "Do: nothing, if that's what you expected. If not, find out which network or "
                    "device your traffic goes through.",
                    ROUTE[family],
                )
            )
    return results


def _sent(lookup: dict, answered: bool) -> Finding:
    sent = lookup.get("sent") if isinstance(lookup.get("sent"), list) else []
    count = len([item for item in sent if isinstance(item, str)])
    dns = ", and asked your DNS server for each address's name" if answered else ""
    told = ", and your DNS server knows the names were asked for" if answered else ""
    return section.finding(
        "recon.public.sent",
        "lookup",
        "info",
        "certain",
        "what Athena sent during this lookup",
        f"Athena asked {HOST} about this connection",
        f"Saw: Athena made {count} HTTPS request{'s' if count != 1 else ''} to {HOST}{dns}. "
        "They held your address and its network, which the connection reveals anyway, and "
        "nothing else about you.\n"
        f"Means: the RIPE NCC, who run {HOST}, now know this address used Athena"
        f"{told}. Athena kept nothing: the answer is shown and dropped.\n"
        f"Do: nothing. {COMMERCIAL}",
    )


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    if not any(check.status == "ran" for check in checks):
        if any(check.id == section.check_id(NAME) for check in checks):
            return ["Not looked up", f"p: look up (asks {HOST})"]
        return ["Couldn't reach " + HOST, "p: try again"]
    lines = []
    by_rule: dict[str, list[Finding]] = {}
    for finding in findings:
        by_rule.setdefault(finding.rule, []).append(finding)
    for finding in by_rule.get("recon.public.address", [])[:2]:
        lines.append(finding.title.removeprefix("Websites see your ").replace(" address as", ":"))
    owners = by_rule.get("recon.public.owner", [])
    if owners:
        lines.append(owners[0].title.split(" belongs to ", 1)[-1][:40])
    if by_rule.get("recon.vpn.not_used"):
        lines.append("VPN may not be in use")
    elif by_rule.get("recon.public.hosting"):
        lines.append("Looks like a VPN or hosting")
    return lines[:4]
