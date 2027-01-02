"""Outside: where a connection breaks, and whether anything on the way tampers with it.

This runs only with `athena recon here --outside`. The sending is in `tools/recon/outside_net.py`,
the one file in this part that opens sockets for it. This module judges what that walk got, with
this machine's routes, links and router taken from `here`. It's pure: the same data always gives the
same findings, and nothing here reads the machine or the network.

The walk goes in order, for IPv4 and for IPv6, and names the first step that fails: link, address,
gateway, DNS through the system's resolver, TCP, plain HTTP, HTTPS. Path size is checked after that.
Then tampering is judged. The captive portal check comes first, because portals look like attacks
(RFC 8952, the Captive Portal API).

A check that couldn't be made says `failed`, `skipped` or `unsupported`, never a fine result. The
best outcome is "no tampering seen in the checks that ran". That is not a sign the network is safe:
most tampering can't be seen from one machine.
"""

import email.utils
import ipaddress

from athena.contract import Action, Check, Finding
from athena.core.sanitize import sanitize
from athena.domains.recon import section

NAME = "here"
FAMILIES = (("ipv4", "IPv4", 4), ("ipv6", "IPv6", 6))
STEPS = ("link", "address", "gateway", "dns", "tcp", "http", "https")
# The fixed internet hosts. These are the only ones `outside_net` may contact: it checks each
# request against HOSTS first. `athena recon here --outside` names them before it sends anything.
CAPTIVE_HOST = "detectportal.firefox.com"
# Firefox's own connectivity check. It answers 200 with the one word below. Anything else, a
# redirect included, is taken as interference.
CAPTIVE_URL = f"http://{CAPTIVE_HOST}/success.txt"
CAPTIVE_WORD = "success"
WALK_HOST = "www.kernel.org"  # DNS, TCP and HTTPS steps of the walk.
TLS_HOSTS = (WALK_HOST, "www.debian.org")  # Both must verify against the system's trust store.
# DNS over HTTPS, in Cloudflare's JSON form at /dns-query. That form has no RFC (RFC 8484 is
# the wire form), so only its Status and Answer fields are read.
DOH_HOST = "cloudflare-dns.com"
RESOLVER_V4 = "1.1.1.1"  # Plain UDP DNS, for the path size test only.
HOSTS = tuple(dict.fromkeys((CAPTIVE_HOST, WALK_HOST, *TLS_HOSTS, DOH_HOST, RESOLVER_V4)))
# Two names that can't exist: `.invalid` is reserved by RFC 6761, and a random label under
# example.com is never registered (RFC 2606). A resolver that answers either has made one up.
NONEXISTENT = ("a name ending in .invalid (RFC 6761)", "a random name under example.com (RFC 2606)")
# Kerberos's default maximum clock skew: `clockskew` in MIT krb5.conf(5), 300 seconds. Past it,
# timestamps in TLS and Kerberos start to be refused, so a clock this far off is called wrong.
CLOCK_SECONDS = 300
# The largest UDP payload that crosses a 1500-byte Ethernet link (IEEE 802.3) unfragmented: less
# the IPv4 header (20 bytes, RFC 791) and the UDP header (8 bytes, RFC 768). RFC 1191 describes
# how a router says a packet is too big, and what would fit.
PATH_FULL = 1500
PATH_QUERY = PATH_FULL - 28
# The organisations of the CAs in Mozilla's root store, as shipped in Fedora's ca-certificates
# bundle (tls-ca-bundle.pem, 2027-01-02), plus "Let's Encrypt", which signs with intermediates
# that aren't roots. A name not here may still be public, so a finding built on it says "possible".
PUBLIC_ISSUERS = frozenset(
    {
        "ACCV",
        "Actalis S.p.A./03358520967",
        "Agence Nationale de Certification Electronique",
        "Amazon",
        "ANF Autoridad de Certificacion",
        "Asseco Data Systems S.A.",
        "Atos",
        "BEIJING CERTIFICATE AUTHORITY",
        "Certainly",
        "CERTSIGN SA",
        "China Financial Certification Authority",
        "Chunghwa Telecom Co., Ltd.",
        "COMODO CA Limited",
        "Cybertrust Japan Co., Ltd.",
        "Deutsche Telekom Security GmbH",
        "DigiCert Inc",
        "DigiCert, Inc.",
        "Disig a.s.",
        "D-Trust GmbH",
        "eMudhra Technologies Limited",
        "FNMT-RCM",
        "GlobalSign",
        "GlobalSign nv-sa",
        "GoDaddy.com, Inc.",
        "Google Trust Services LLC",
        "GUANG DONG CERTIFICATE AUTHORITY CO.,LTD.",
        "Hellenic Academic and Research Institutions CA",
        "Hellenic Academic and Research Institutions Cert. Authority",
        "Hongkong Post",
        "IdenTrust",
        "Internet Security Research Group",
        "iTrusChina Co.,Ltd.",
        "IZENPE S.A.",
        "Krajowa Izba Rozliczeniowa S.A.",
        "Let's Encrypt",
        "Microsec Ltd.",
        "Microsoft Corporation",
        "NAVER BUSINESS PLATFORM Corp.",
        "NetLock Kft.",
        "OISTE Foundation",
        "QuoVadis Limited",
        "SECOM Trust Systems Co., Ltd.",
        "SECOM Trust Systems CO.,LTD.",
        "Sectigo Limited",
        "SSL Corporation",
        "Starfield Technologies, Inc.",
        "SwissSign AG",
        "TAIWAN-CA",
        "Telia Company AB",
        "Telia Finland Oyj",
        "The USERTRUST Network",
        "TrustAsia Technologies, Inc.",
        "T-Systems Enterprise Services GmbH",
        "Turkiye Bilimsel ve Teknolojik Arastirma Kurumu - TUBITAK",
        "UniTrust",
        "Unizeto Technologies S.A.",
        "WISeKey",
    }
)
AGAIN = Action(
    "recon.here.outside.again",
    "Look again, with the same checks",
    ("athena", "recon", "here", "--outside"),
    needs_network=True,
)
ROUTES = Action("recon.here.outside.routes", "See the routes", ("ip", "-j", "route", "show"))
# What each step that breaks most often means, said once, in plain words.
_BREAK_WORDS = {
    "link": "the link itself",
    "address": "this machine's address",
    "gateway": "the router",
    "dns": "name lookups (DNS)",
    "tcp": "making a TCP connection",
    "http": "plain HTTP",
    "https": "HTTPS",
}
_BREAK_DO = {
    "link": "Check the cable or Wi-Fi, and that the link is up.",
    "address": "Check the connection's settings, or reconnect to get an address.",
    "gateway": "Check the router is on and reachable from this machine.",
    "dns": "Try another DNS server, or check the one this machine uses.",
    "tcp": "A firewall, or the network, may block the way out. Check the firewall's rules.",
    "http": "A proxy, a captive portal or a firewall may be in the way.",
    "https": "Check the clock, and whether a proxy or an antivirus is changing secure connections.",
}


DEADLINE = 45  # Seconds for the whole walk. Steps that would start after it are skipped.


def made_up(name: str) -> bool:
    """True for a name `outside_net` makes: a random label, under a suffix reserved for this."""
    label, _, suffix = name.partition(".")
    return (
        label.startswith("athena-")
        and len(label) == len("athena-") + 12
        and suffix in ("invalid", "example.com")
    )


def announce() -> str:
    """The hosts this walk may contact, named before it sends anything."""
    return (
        "`--outside` contacts these fixed hosts, over IPv4 and IPv6, about a dozen small requests "
        f"in all, and stops after {DEADLINE} seconds: {', '.join(HOSTS)}. It also asks your "
        f"resolver for {NONEXISTENT[0]} and {NONEXISTENT[1]}. Nothing about this machine or you is "
        "sent, and nothing is kept."
    )


# ---- Judging. Pure: the same data always gives the same findings.


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def _text(value: object, cap: int = 80) -> str:
    return sanitize(str(value))[:cap] if value is not None else ""


def address_of(value: object, version: int) -> str:
    """A validated address of one family, or "" for anything else the walk sent."""
    try:
        parsed = ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        return ""
    return str(parsed) if parsed is not None and parsed.version == version else ""


def _addresses(part: dict, version: int) -> list[str]:
    found = [address_of(item, version) for item in _list(part.get("addresses"))]
    return [item for item in found if item]


def _public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def _check(part: str, status: str, reason: str = "") -> Check:
    return Check(section.check_id(NAME, f"outside.{part}"), status, reason)


def default_route(routes: dict) -> dict | None:
    """The first default route that leaves by a physical link or a VPN."""
    for item in _list(routes.get("items")):
        if isinstance(item, dict) and item.get("kind") == "default":
            if item.get("device") in ("physical", "vpn"):
                return item
    return None


# ---- The walk, in order. Each returns (status, reason); the reason is "" when it ran.


def _link(local: dict, version: int, label: str) -> tuple[str, str, str]:
    routes = _dict(_dict(local.get("routes")).get(f"v{version}"))
    if routes.get("failure"):
        return (
            "failed",
            f"Athena couldn't read the {label} routes ({_text(routes['failure'])}).",
            "",
        )
    route = default_route(routes)
    if route is None:
        return "failed", f"There's no default {label} route, so nothing leaves on {label}.", ""
    dev = _text(route.get("dev"), 20)
    iface = next(
        (i for i in _list(_dict(local.get("interfaces")).get("items")) if i.get("name") == dev),
        None,
    )
    if not isinstance(iface, dict):
        return "skipped", f"Athena couldn't read the link {dev}.", dev
    if not iface.get("up"):
        return "failed", f"The link {dev} is down.", dev
    return "ran", "", dev


def _address_step(local: dict, version: int, dev: str, label: str) -> tuple[str, str]:
    iface = next(
        (i for i in _list(_dict(local.get("interfaces")).get("items")) if i.get("name") == dev),
        {},
    )
    kinds = [str(k) for k in _list(iface.get("v4" if version == 4 else "v6"))]
    if any(k in ("private", "carrier", "public") for k in kinds):
        return "ran", ""
    if kinds:
        return "failed", f"{dev} has only a link-local {label} address, which can't leave it."
    return "failed", f"{dev} has no {label} address."


def _gateway(local: dict, version: int, label: str) -> tuple[str, str]:
    if version == 6:
        return "skipped", (
            "The IPv6 router isn't checked. Athena sends nothing to it, and the kernel's table "
            "isn't read for it here."
        )
    gateway = _dict(local.get("gateway"))
    if gateway.get("failure"):
        return "skipped", f"The router couldn't be checked ({_text(gateway['failure'])})."
    if not gateway.get("ip"):
        return "skipped", "There's no router address: traffic goes straight out the link."
    if gateway.get("seen") is True:
        return "ran", ""
    return "skipped", (
        "The router's entry in the kernel's table isn't current. Athena sends nothing to the "
        "router, so it isn't checked."
    )


def _probe(part: dict, what: str) -> tuple[str, str]:
    """For a step that asks something: its status and reason, from what the walk recorded."""
    status = part.get("status")
    reason = _text(part.get("reason"), 200)
    if status == "ok":
        return "ran", ""
    if status == "none":
        return "failed", f"{what} doesn't exist in the resolver's answer."
    if status == "failed":
        return "failed", reason or f"{what} couldn't be reached."
    return "skipped", reason or f"{what} wasn't tried."


# ---- Judging all of it


def judge(local: dict, walk: dict) -> tuple[list[Finding], list[Check]]:
    """The walk's findings and checks. `local` is `here`'s data, `walk` what `outside_net` got."""
    local = _dict(local)
    walk = _dict(walk)
    findings: list[Finding] = []
    checks: list[Check] = []
    got = _dict(walk.get("families"))
    for family, label, version in FAMILIES:
        part = _dict(got.get(family))
        found, steps = _family(family, label, version, local, part)
        findings += found
        checks += steps
    tamper_findings, tamper_checks = _tampering(walk, got)
    findings += tamper_findings
    checks += tamper_checks
    if not tamper_findings and any(c.status == "ran" for c in tamper_checks):
        findings.append(_none_seen(tamper_checks))
    elif not any(c.status == "ran" for c in tamper_checks):
        checks.append(_check("tamper", "skipped", "None of the tampering checks ran."))
    return findings, checks


def _family(family: str, label: str, version: int, local: dict, part: dict):
    """One family's walk: its checks in order, and the break finding if a step failed."""
    results: dict[str, tuple[str, str]] = {}
    dev = ""
    link, reason, dev = _link(local, version, label)
    results["link"] = (link, reason)
    if link == "ran":
        results["address"] = _address_step(local, version, dev, label)
    else:
        results["address"] = ("skipped", "Not checked, because the link didn't work.")
    results["gateway"] = _gateway(local, version, label)
    dns = _dict(part.get("dns"))
    results["dns"] = _dns_step(dns, version, label)
    results["tcp"] = _probe(_dict(part.get("tcp")), "The TCP connection")
    results["http"] = _probe(_dict(part.get("http")), "Plain HTTP")
    results["https"] = _https_step(_dict(part.get("https")))
    steps = []
    broke = None
    for step in STEPS:
        status, reason = results[step]
        steps.append(_check(f"{family}.{step}", _status(status), reason))
        if status == "failed" and broke is None:
            broke = step
    findings: list[Finding] = []
    if broke:
        findings.append(_break(family, label, broke, results[broke][1]))
    else:
        findings.append(_reached(family, label))
    path_findings, path_check = _path(family, label, _dict(part.get("path")), version)
    findings += path_findings
    steps.append(path_check)
    return findings, steps


def _status(status: str) -> str:
    return status if status in ("ran", "failed", "skipped", "unsupported") else "failed"


def _dns_step(dns: dict, version: int, label: str) -> tuple[str, str]:
    status, reason = _probe(dns, f"{WALK_HOST}")
    if status == "ran" and not _addresses(dns, version):
        return "failed", f"The resolver's answer for {WALK_HOST} had no {label} address."
    return status, reason


def _https_step(https: dict) -> tuple[str, str]:
    """Walk host only: it has to verify, not just answer. The second host is a tamper check."""
    hosts = [_dict(h) for h in _list(https.get("hosts"))]
    main = next((h for h in hosts if h.get("host") == WALK_HOST), None)
    if main is None:
        return "skipped", "HTTPS wasn't tried."
    status = main.get("status")
    if status == "ok":
        return "ran", ""
    if status == "verify":
        return "failed", (
            f"The certificate for {WALK_HOST} doesn't verify against this machine's trust store."
        )
    if status == "failed":
        return "failed", _text(main.get("reason"), 200) or "HTTPS couldn't connect."
    return "skipped", _text(main.get("reason"), 200) or "HTTPS wasn't tried."


def _break(family: str, label: str, step: str, reason: str) -> Finding:
    return section.finding(
        "recon.here.outside.break",
        family,
        "info",
        "certain",
        "Walked in order, over " + label + ". The first step that failed is named.",
        f"{label}: the connection breaks at {_BREAK_WORDS[step]}",
        f"Saw: the step {_BREAK_WORDS[step]} failed. {reason}\n"
        "Means: nothing after it could be checked, so the later steps are skipped. The steps "
        "before it worked, as far as Athena could tell.\n"
        f"Do: {_BREAK_DO[step]}",
        ROUTES,
        AGAIN,
        external=True,
    )


def _reached(family: str, label: str) -> Finding:
    return section.finding(
        "recon.here.outside.reached",
        family,
        "info",
        "certain",
        "Walked in order, over " + label + ", to HTTPS.",
        f"{label}: got through every step to HTTPS",
        "Saw: each step from the link to HTTPS got an answer over " + label + ".\n"
        "Means: the connection works for these hosts. That says nothing about the tampering "
        "checks below.\n"
        "Do: nothing from this step.",
        external=True,
    )


def _path(family: str, label: str, part: dict, version: int) -> tuple[list[Finding], Check]:
    """Path size. Only IPv4 is tested: `outside_net` sends its query over IPv4 only."""
    if version == 6:
        return [], _check(
            f"{family}.path",
            "unsupported",
            (
                "Path size isn't tested over IPv6 here. IPv6 links carry at least 1280 bytes (RFC "
                "8200), so a smaller path is rare."
            ),
        )
    status, mtu = part.get("status"), part.get("mtu")
    if status == "ok" and isinstance(mtu, int):
        check = _check(f"{family}.path", "ran")
        return ([_narrow(family, label, mtu)] if mtu < PATH_FULL else []), check
    if status == "silent":
        why = "No router said the packet was too big, and the resolver ignored it. Most do."
        return [], _check(f"{family}.path", "skipped", why)
    why = _text(part.get("reason"), 200) or "The path size couldn't be tested."
    return [], _check(f"{family}.path", "skipped" if status == "skipped" else "failed", why)


def _narrow(family: str, label: str, mtu: int) -> Finding:
    return section.finding(
        "recon.here.outside.path",
        family,
        "info",
        "certain",
        f"Sent one {PATH_FULL}-byte packet with the Don't Fragment bit set, over {label}.",
        f"The way out carries packets up to {mtu} bytes",
        f"Saw: a {PATH_FULL}-byte packet was refused, and {mtu} bytes is what fits.\n"
        "Means: this is normal on a VPN, or on broadband that uses PPPoE (1492 bytes). The refusal "
        "got back to this machine, so it can adjust by itself.\n"
        "Do: nothing, unless big downloads stall while small pages load. Then set this size on "
        "the router or the link.",
        external=True,
    )


def _tampering(walk: dict, got: dict) -> tuple[list[Finding], list[Check]]:
    findings: list[Finding] = []
    checks: list[Check] = []
    for family, label, version in FAMILIES:
        part = _dict(got.get(family))
        findings += _captive(family, label, _dict(part.get("http")), checks)
        findings += _compare(family, label, version, part, checks)
    tamper = _dict(walk.get("tamper"))
    for key, text in (("invalid", NONEXISTENT[0]), ("random", NONEXISTENT[1])):
        found = _dict(tamper.get(key))
        if found.get("status") == "ok" and _addresses(found, 4) + _addresses(found, 6):
            findings.append(_invented(key, text))
            checks.append(_check(f"tamper.{key}", "ran"))
        elif found.get("status") == "none":
            checks.append(_check(f"tamper.{key}", "ran"))
        else:
            checks.append(
                _check(
                    f"tamper.{key}",
                    _status("failed" if found.get("status") == "failed" else "skipped"),
                    _text(found.get("reason"), 200) or f"{text} wasn't asked.",
                )
            )
    findings += _issuers(_dict(walk), checks)
    findings += _clock(_dict(walk.get("clock")), checks)
    return findings, checks


def _captive(family: str, label: str, http: dict, checks: list[Check]) -> list[Finding]:
    status = http.get("status")
    if status != "ok":
        checks.append(
            _check(
                f"{family}.captive",
                "failed" if status == "failed" else "skipped",
                _text(http.get("reason"), 200) or "No plain HTTP answer.",
            )
        )
        return []
    code = http.get("code")
    if code == 200 and http.get("expected") is True:
        checks.append(_check(f"{family}.captive", "ran"))
        return []
    checks.append(_check(f"{family}.captive", "ran"))
    shown = f"HTTP {code}" if isinstance(code, int) else "an answer Athena didn't expect"
    return [
        section.finding(
            "recon.here.outside.captive",
            family,
            "medium",
            "possible",
            f"Asked {CAPTIVE_URL} over plain HTTP, over {label}, and did not follow redirects.",
            "A captive portal or proxy may be answering",
            f"Saw: {shown} where {CAPTIVE_HOST} should answer with one known word.\n"
            "Means: a hotel, airport or café login page, or a proxy, may answer in its place. "
            "Those are normal on public Wi-Fi. A hostile network can do the same to hide "
            "tampering.\n"
            "Do: open a plain web page in a browser and sign in if asked. If no page asks, "
            "treat the network as one that may change traffic.",
            AGAIN,
            external=True,
        )
    ]


def _compare(
    family: str, label: str, version: int, part: dict, checks: list[Check]
) -> list[Finding]:
    """Does the system's resolver agree with a fixed DNS-over-HTTPS resolver about WALK_HOST?"""
    part_doh = _dict(part.get("doh"))
    if part_doh.get("status") != "ok":
        checks.append(
            _check(
                f"{family}.dns_compare",
                "failed" if part_doh.get("status") == "failed" else "skipped",
                _text(part_doh.get("reason"), 200)
                or f"{DOH_HOST} wasn't asked, so the answers weren't compared.",
            )
        )
        return []
    doh = set(_addresses(part_doh, version))
    system = _dict(part.get("dns"))
    if system.get("status") == "none" and doh:
        checks.append(_check(f"{family}.dns_compare", "ran"))
        return [
            _split(
                family,
                label,
                "possible",
                "The resolver says " + WALK_HOST + " doesn't exist, "
                "but a fixed public resolver over HTTPS has an address for it.",
            )
        ]
    got = set(_addresses(system, version))
    if not got or not doh:
        checks.append(
            _check(
                f"{family}.dns_compare",
                "skipped",
                "One side gave no address, so the answers weren't compared.",
            )
        )
        return []
    checks.append(_check(f"{family}.dns_compare", "ran"))
    if not got & doh and not any(_public(a) for a in got) and any(_public(a) for a in doh):
        return [
            _split(
                family,
                label,
                "likely",
                f"The resolver answers {WALK_HOST} with addresses "
                "inside this network, but the public resolver answers with public ones.",
            )
        ]
    return []


def _split(family: str, label: str, confidence: str, saw: str) -> Finding:
    return section.finding(
        "recon.here.outside.dns_compare",
        family,
        "medium",
        confidence,
        f"Asked the system's resolver, and {DOH_HOST} over HTTPS, the same name, over {label}.",
        "Name lookups may be altered",
        f"Saw: {saw}\n"
        "Means: the resolver on this connection may be giving false answers. Different addresses "
        "alone are normal, since big sites use many servers, so this only counts when the answers "
        "can't both be right.\n"
        "Do: use a DNS server you trust, or DNS over HTTPS in your system settings. Look again "
        "from another network, to tell the network from this machine.",
        AGAIN,
        external=True,
    )


def _invented(key: str, text: str) -> Finding:
    return section.finding(
        "recon.here.outside.dns_invented",
        key,
        "medium",
        "likely",
        f"Asked the system's resolver for {text}.",
        "The resolver makes up answers for names that can't exist",
        f"Saw: the resolver answered for {text}, where a name like that has no answer.\n"
        "Means: the network's resolver may send you to its own servers for names it should not "
        "know. Search pages and ad-injecting networks do this.\n"
        "Do: use a DNS server you trust, or DNS over HTTPS in your system settings.",
        AGAIN,
        external=True,
    )


def _unverified(name: str) -> Finding:
    return section.finding(
        "recon.here.outside.unverified",
        name,
        "high",
        "possible",
        f"Connected to {name} over HTTPS, and checked its certificate against this machine's "
        "trust store.",
        "Something may be answering in place of a secure site",
        f"Saw: the certificate given for {name} doesn't verify on this machine.\n"
        "Means: a login page, a filter or an attacker may be answering instead. A wrong clock or "
        "an old list of trusted authorities can look the same.\n"
        "Do: don't click past certificate warnings or sign in to anything here. Check the clock "
        "with `timedatectl status`, then look again from another network.",
        AGAIN,
        external=True,
    )


def _issuers(walk: dict, checks: list[Check]) -> list[Finding]:
    """Each verified HTTPS host's issuer, against the public CAs. A private one is a finding."""
    findings: list[Finding] = []
    hosts = []
    for family, _label, _version in FAMILIES:
        part = _dict(_dict(walk.get("families")).get(family))
        hosts += [_dict(item) for item in _list(_dict(part.get("https")).get("hosts"))]
    verified = [host for host in hosts if host.get("status") == "ok"]
    for name in sorted({_text(h.get("host"), 80) for h in hosts if h.get("status") == "verify"}):
        findings.append(_unverified(name))
    for host in verified:
        name = _text(host.get("host"), 80)
        org = _text(host.get("issuer"), 80)
        if org in PUBLIC_ISSUERS:
            continue
        shown = org or "a name Athena couldn't read"
        findings.append(
            section.finding(
                "recon.here.outside.issuer",
                name,
                "medium",
                "possible",
                f"Read the certificate chain for {name}, and checked its issuer against the "
                "public CAs in Mozilla's root store.",
                "A private certificate authority is signing secure connections",
                f"Saw: the certificate for {name} is signed by {shown}. That isn't a public "
                "certificate authority, but the chain verifies on this machine.\n"
                "Means: a company, an antivirus, a school or an attacker may have added its own "
                "authority here, and be reading secure connections. Many companies do this on "
                "purpose.\n"
                "Do: if you didn't expect it, check the trust store's added certificates, and ask "
                "whoever runs this machine or network.",
                AGAIN,
                external=True,
            )
        )
    checks.append(
        _check(
            "tamper.issuer",
            "ran" if verified or findings else "skipped",
            "" if verified or findings else "No HTTPS certificate was received.",
        )
    )
    return findings


def _clock(clock: dict, checks: list[Check]) -> list[Finding]:
    date = clock.get("date")
    if not date:
        checks.append(
            _check("tamper.clock", "skipped", "No Date header came back to compare with.")
        )
        return []
    try:
        server = email.utils.parsedate_to_datetime(str(date)[:64]).timestamp()
        local = float(clock.get("local"))
    except (TypeError, ValueError, OverflowError):
        checks.append(_check("tamper.clock", "failed", "The Date header couldn't be read."))
        return []
    checks.append(_check("tamper.clock", "ran"))
    skew = local - server
    if abs(skew) <= CLOCK_SECONDS:
        return []
    way = "ahead of" if skew > 0 else "behind"
    minutes = round(abs(skew) / 60)
    return [
        section.finding(
            "recon.here.outside.clock",
            "clock",
            "low",
            "possible",
            f"Compared this machine's clock with the Date header from {CAPTIVE_HOST}.",
            "This machine's clock is far off",
            f"Saw: this clock is about {minutes} minutes {way} the server's Date header.\n"
            f"Means: secure connections check dates, so a clock this far off can make valid "
            f"certificates look expired or not yet valid. The {CLOCK_SECONDS // 60}-minute limit "
            "is Kerberos's default. The Date header comes from a server, whose clock may be off "
            "too.\n"
            "Do: turn on network time sync, and check with `timedatectl status`.",
            Action("recon.here.outside.clock", "See the clock status", ("timedatectl", "status")),
            external=True,
        )
    ]


def _none_seen(checks: list[Check]) -> Finding:
    ran = sum(check.status == "ran" for check in checks)
    return section.finding(
        "recon.here.outside.none_seen",
        "tamper",
        "info",
        "certain",
        "The tampering checks above that ran.",
        "No tampering seen in the checks that ran",
        f"Saw: nothing odd in the {ran} of {len(checks)} tampering checks that ran.\n"
        "Means: this is not a sign the network is safe. Most tampering, such as a VPN or a proxy "
        "between a site and this machine, can't be seen from one machine.\n"
        "Do: nothing from this check.",
        external=True,
    )
