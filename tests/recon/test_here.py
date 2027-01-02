"""Here (`athena recon here`): what this machine can tell about its network, sending nothing.

Every test feeds made-up outputs through `assemble`, or a fake probe through `collect`, so nothing
here reads the real machine. Addresses are private or documentation ranges. Hardware addresses,
network names and everything else are made up.
"""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import here, section
from athena.domains.recon.sections import DEFAULT, SECTIONS
from athena.safety import probe

runner = CliRunner()
NO_SYS = Path("/nonexistent-here-test/sys")
MAC = "02:5a:11:22:33:44"  # The router's made-up hardware address, in every test that needs one.
SSID = "Cafe \x1b[2J\u202e guest"  # A hostile network name. It must never reach any output.


def good(text: str = "") -> dict:
    return {"stdout": text, "failure": ""}


def bad(failure: str = "failed") -> dict:
    return {"stdout": "", "failure": failure}


def dump(value) -> dict:
    return good(json.dumps(value))


LAN = {"dst": "192.168.1.0/24", "dev": "wlan0", "protocol": "kernel", "scope": "link"}
DEFAULT_WIFI = {"dst": "default", "gateway": "192.168.1.1", "dev": "wlan0", "protocol": "dhcp"}
# The VPN server's own host route, through the physical router. Normal, so never a finding.
SERVER_HOST = {"dst": "198.51.100.7", "gateway": "192.168.1.1", "dev": "wlan0", "protocol": "dhcp"}
DOCKER = {"dst": "172.17.0.0/16", "dev": "docker0", "protocol": "kernel", "scope": "link"}
LIBVIRT = {"dst": "192.168.122.0/24", "dev": "virbr0", "protocol": "kernel", "scope": "link"}
FULL_TUNNEL = [
    {"dst": "default", "dev": "tun0", "protocol": "static", "metric": 50},
    SERVER_HOST,
    {**DEFAULT_WIFI, "metric": 600},
    LAN,
]
ROUTES_HOME = [{**DEFAULT_WIFI, "metric": 600}, LAN, DOCKER, LIBVIRT]
TUN_LINK = {
    "ifname": "tun0",
    "flags": ["POINTOPOINT", "UP", "LOWER_UP"],
    "linkinfo": {"info_kind": "tun"},
}
TUN_ADDR = {
    "ifname": "tun0",
    "flags": ["UP"],
    "addr_info": [{"family": "inet", "local": "10.8.0.2", "prefixlen": 24}],
}
WLAN_ADDR = {
    "ifname": "wlan0",
    "flags": ["UP"],
    "addr_info": [{"family": "inet", "local": "192.168.1.50", "prefixlen": 24}],
}
DOCKER_LINK = {"ifname": "docker0", "flags": ["UP"], "linkinfo": {"info_kind": "bridge"}}
DHCP_CLIENT = "udp UNCONN 0 0 0.0.0.0%eth0:68 0.0.0.0:* uid:998 ino:1 sk:1 <->\n"
LOOPBACK_LISTENER = (
    "tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* uid:0 ino:1 sk:1 cgroup:/system.slice/cups.service\n"
)
SSHD = (
    "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* uid:0 ino:1 sk:1 cgroup:/system.slice/sshd.service\n"
    "tcp LISTEN 0 128 [::]:22 [::]:* uid:0 ino:2 sk:2 cgroup:/system.slice/sshd.service\n"
)
DNS_HOME = """Global
       Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
resolv.conf mode: stub

Link 2 (wlan0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1
        DNS Domain: ~.
     Default Route: yes
"""
DNS_VPN_DEFAULT = """Link 2 (wlan0)
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1
     Default Route: no

Link 3 (tun0)
Current DNS Server: 10.8.0.1
       DNS Servers: 10.8.0.1
     Default Route: yes
"""
WIFI_WPA2 = r"*:Cafe:02\:5a\:11\:22\:33\:44:WPA2 WPA3:70:6:2412 MHz" + "\n"


def neighbour(address: str, mac: str = MAC, dev: str = "wlan0", state: str = "REACHABLE") -> dict:
    return {"dst": address, "dev": dev, "lladdr": mac, "state": [state]}


def build(**changes) -> dict:
    """Every probe output for a quiet home Wi-Fi network with no VPN, then `changes` on top."""
    routes4 = ROUTES_HOME
    links = [{"ifname": "wlan0", "flags": ["BROADCAST", "UP", "LOWER_UP"]}, DOCKER_LINK]
    outputs = {
        "routes4": dump(routes4),
        "routes6": dump([]),
        "links": dump(links),
        "addresses": dump(
            [
                WLAN_ADDR,
                {
                    "ifname": "docker0",
                    "flags": ["UP"],
                    "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}],
                },
            ]
        ),
        "neighbours": dump([neighbour("192.168.1.1")]),
        "listeners": good(LOOPBACK_LISTENER),
        "firewall_state": good("running\n"),
        "firewall_services": good(""),
        "firewall_ports": good(""),
        "dns": good(DNS_HOME),
        "wifi": good(WIFI_WPA2),
    }
    for name, value in changes.items():
        outputs[name] = value if isinstance(value, dict) else dump(value)
    return outputs


def vpn(*, up: bool = True, routes: list | None = None, dns: str | None = None, v6=None) -> dict:
    """Build changes for a tunnel called tun0, with its routes and DNS, as `build` takes them."""
    changes = {
        "routes4": FULL_TUNNEL if routes is None else routes,
        "links": [
            {"ifname": "wlan0", "flags": ["UP"]},
            DOCKER_LINK,
            {**TUN_LINK, "flags": TUN_LINK["flags"] if up else ["POINTOPOINT"]},
        ],
        "addresses": [WLAN_ADDR, TUN_ADDR],
    }
    if dns is not None:
        changes["dns"] = good(dns)
    if v6 is not None:
        changes["routes6"] = v6
    return changes


def run(**changes) -> tuple[list, list]:
    return here.judge(here.assemble(build(**changes), NO_SYS))


def rules(findings) -> dict:
    return {finding.rule: finding for finding in findings}


def status(checks, part: str) -> str | None:
    found = next((c for c in checks if c.id == f"recon.here.{part}"), None)
    return found.status if found else None


def text_of(findings) -> str:
    return json.dumps([finding.to_dict() for finding in findings], ensure_ascii=False)


def flagged(findings) -> list:
    return [f for f in findings if f.severity in ("high", "medium", "low")]


# ---- What the report is made of


def test_the_quiet_home_network_has_nothing_flagged_and_says_what_it_read():
    findings, checks = run()
    assert flagged(findings) == []
    assert status(checks, "routes") == "ran"
    assert status(checks, "gateway") == "ran"
    assert status(checks, "wifi") == "ran"
    assert status(checks, "listeners") == "ran"
    assert rules(findings)["recon.here.facts"].title == "Your default route goes out wlan0 (Wi-Fi)"


def test_a_cgnat_address_is_named_as_a_kind_and_never_printed():
    shared = {
        **WLAN_ADDR,
        "addr_info": [{"family": "inet", "local": "100.64.3.9", "prefixlen": 10}],
    }
    findings, _checks = run(addresses=[shared])
    facts = rules(findings)["recon.here.facts"]
    assert "CGNAT" in facts.detail and "100.64.3.9" not in text_of(findings)


def test_no_default_route_says_so_and_flags_nothing():
    findings, checks = run(routes4=[LAN], routes6=[], links=[], addresses=[WLAN_ADDR])
    assert rules(findings)["recon.here.facts"].title == "No default route"
    assert flagged(findings) == []


def test_unreadable_routes_are_never_called_no_route():
    findings, checks = run(routes4=bad(), routes6=bad())
    assert rules(findings)["recon.here.facts"].title == "Athena couldn't read this machine's routes"
    assert status(checks, "routes") == "failed"
    assert "No default route" not in text_of(findings)


# ---- 1. Routes that bypass a tunnel


def test_routes_more_specific_than_a_full_tunnel_are_a_possible_bypass():
    tunnel_bypass = [
        {"dst": "0.0.0.0/1", "gateway": "192.168.1.1", "dev": "wlan0", "protocol": "dhcp"},
        {"dst": "128.0.0.0/1", "gateway": "192.168.1.1", "dev": "wlan0", "protocol": "dhcp"},
    ]
    findings, checks = run(**vpn(routes=FULL_TUNNEL + tunnel_bypass))
    finding = rules(findings)["recon.here.tunnel_bypass"]
    assert finding.severity == "high" and finding.confidence == "possible"
    assert "TunnelVision" in finding.detail and "added by dhcp" in finding.detail
    assert "2 routes out of wlan0" in finding.detail
    assert status(checks, "routes") == "ran"


def test_two_halves_through_a_vpn_are_a_full_tunnel():
    """OpenVPN adds 0.0.0.0/1 and 128.0.0.0/1, and leaves the old default route there."""
    halves = [{"dst": dst, "dev": "tun0"} for dst in ("0.0.0.0/1", "128.0.0.0/1")]
    evil = {"dst": "203.0.113.0/24", "gateway": "192.168.1.1", "dev": "wlan0", "protocol": "dhcp"}
    usual = [DEFAULT_WIFI, LAN, SERVER_HOST]
    outside = [{"dst": "default", "gateway": "fe80::1", "dev": "wlan0", "protocol": "ra"}]
    findings, _ = run(**vpn(routes=[*usual, *halves, evil], v6=outside))
    assert "recon.here.tunnel_bypass" in rules(findings)
    assert "recon.here.ipv6_leak" in rules(findings)
    assert "goes out the VPN, tun0" in rules(findings)["recon.here.facts"].title
    findings, _ = run(**vpn(routes=[*usual, *halves[:1], evil]))
    assert "recon.here.tunnel_bypass" not in rules(findings)
    six = [*outside, {"dst": "2000::/4", "dev": "tun0"}, {"dst": "3000::/4", "dev": "tun0"}]
    findings, _ = run(**vpn(routes=[*usual, *halves], v6=six))
    assert "recon.here.ipv6_leak" not in rules(findings)


def test_one_address_outside_the_vpn_is_named_as_normal_and_two_are_flagged():
    findings, checks = run(**vpn())
    assert "recon.here.tunnel_bypass" not in rules(findings)
    assert any("One address skips the VPN" in check.reason for check in checks)
    second = {**SERVER_HOST, "dst": "203.0.113.9"}
    findings, _ = run(**vpn(routes=[*FULL_TUNNEL, second]))
    assert "recon.here.tunnel_bypass" in rules(findings)


def test_a_private_range_via_the_router_is_a_medium_possible_bypass():
    extra = {"dst": "10.20.0.0/16", "gateway": "192.168.1.1", "dev": "wlan0", "protocol": "static"}
    finding = rules(run(**vpn(routes=FULL_TUNNEL + [extra]))[0])["recon.here.tunnel_bypass"]
    assert finding.severity == "medium" and finding.confidence == "possible"


def test_normal_lan_link_local_multicast_and_vpn_host_routes_are_not_flagged():
    normal = [
        {"dst": "169.254.0.0/16", "dev": "wlan0", "protocol": "kernel", "scope": "link"},
        {"dst": "224.0.0.0/4", "gateway": "192.168.1.1", "dev": "wlan0", "protocol": "static"},
        DOCKER,
        LIBVIRT,
    ]
    findings, checks = run(**vpn(routes=FULL_TUNNEL + normal))
    assert "recon.here.tunnel_bypass" not in rules(findings)
    assert status(checks, "routes") == "ran"


def test_tailscale_routes_are_normal_with_and_without_an_exit_node():
    tailscale = {"ifname": "tailscale0", "flags": ["UP"], "linkinfo": {"info_kind": "tun"}}
    cgnat = {"dst": "100.64.0.0/10", "dev": "tailscale0", "protocol": "static"}
    tailscale_only = {
        "links": [{"ifname": "wlan0", "flags": ["UP"]}, tailscale],
        "addresses": [WLAN_ADDR],
    }
    split = run(**{**vpn(routes=[DEFAULT_WIFI, LAN, cgnat]), **tailscale_only})
    assert "recon.here.tunnel_bypass" not in rules(split[0])
    exit_node_routes = [{"dst": "default", "dev": "tailscale0", "protocol": "static"}, LAN, cgnat]
    exit_node = run(**{**vpn(routes=exit_node_routes), **tailscale_only})
    assert "recon.here.tunnel_bypass" not in rules(exit_node[0])


def test_a_split_tunnel_has_no_tunnel_default_to_bypass():
    split = [
        {"dst": "10.0.0.0/8", "dev": "tun0", "protocol": "static"},
        DEFAULT_WIFI,
        LAN,
    ]
    findings, checks = run(**vpn(routes=split))
    assert "recon.here.tunnel_bypass" not in rules(findings)
    assert "split tunnel" in rules(findings)["recon.here.facts"].detail
    assert status(checks, "routes") == "ran"


def test_a_tunnel_that_is_down_is_not_counted():
    down_routes = FULL_TUNNEL + [{"dst": "0.0.0.0/1", "gateway": "192.168.1.1", "dev": "wlan0"}]
    findings, _checks = run(**vpn(up=False, routes=down_routes))
    assert "recon.here.tunnel_bypass" not in rules(findings)


def test_unreadable_routes_are_a_failed_check_not_a_clear_result():
    findings, checks = run(routes4=bad("timeout"))
    assert "recon.here.tunnel_bypass" not in rules(findings)
    assert status(checks, "routes") == "failed"


# ---- 5. IPv6 leak


def test_ipv6_from_router_advertisements_outside_a_vpn_is_a_likely_leak():
    v6 = dump(
        [{"dst": "default", "gateway": "fe80::1", "dev": "wlan0", "protocol": "ra", "metric": 1024}]
    )
    findings, checks = run(**vpn(), routes6=v6)
    finding = rules(findings)["recon.here.ipv6_leak"]
    assert finding.severity == "high" and finding.confidence == "likely"
    assert "router advertisements" in finding.detail
    assert status(checks, "ipv6") == "ran"


def test_ipv6_through_the_vpn_is_not_a_leak():
    v6 = dump([{"dst": "default", "dev": "tun0", "protocol": "static"}])
    findings, checks = run(**vpn(), routes6=v6)
    assert "recon.here.ipv6_leak" not in rules(findings)
    assert status(checks, "ipv6") == "ran"


def test_no_ipv6_default_at_all_is_not_a_leak():
    findings, _checks = run(**vpn(), routes6=dump([]))
    assert "recon.here.ipv6_leak" not in rules(findings)


def test_a_split_tunnel_is_not_judged_for_ipv6_leaks():
    v6 = dump([{"dst": "default", "gateway": "fe80::1", "dev": "wlan0", "protocol": "ra"}])
    findings, _checks = run(**vpn(routes=[DEFAULT_WIFI, LAN]), routes6=v6)
    assert "recon.here.ipv6_leak" not in rules(findings)


def test_unreadable_ipv6_routes_are_a_failed_check():
    findings, checks = run(**vpn(), routes6=bad())
    assert "recon.here.ipv6_leak" not in rules(findings)
    assert status(checks, "ipv6") == "failed"


# ---- 3. DNS


def test_dns_names_where_each_link_sends_lookups_and_the_vpn_as_the_vpn():
    findings, checks = run(**vpn(dns=DNS_VPN_DEFAULT))
    finding = rules(findings)["recon.here.dns"]
    assert "the VPN" in finding.title and "tun0" in finding.detail
    assert status(checks, "dns") == "ran"


def test_dns_on_the_physical_link_while_the_vpn_is_the_default_is_a_likely_leak():
    finding = rules(run(**vpn(dns=DNS_HOME))[0])["recon.here.dns_leak"]
    assert finding.severity == "medium" and finding.confidence == "likely"
    assert "wlan0" in finding.detail


def test_dns_through_the_vpn_is_not_a_leak():
    findings, checks = run(**vpn(dns=DNS_VPN_DEFAULT))
    assert "recon.here.dns_leak" not in rules(findings)
    assert status(checks, "dns") == "ran"


def test_dns_with_no_vpn_is_not_a_leak_and_still_names_the_servers():
    findings, _checks = run()
    assert "recon.here.dns_leak" not in rules(findings)
    assert "recon.here.dns" in rules(findings)


def test_missing_resolvectl_is_unsupported_and_unread_dns_is_failed():
    findings, checks = run(dns=bad("missing_program"))
    assert status(checks, "dns") == "unsupported"
    assert "recon.here.dns" not in rules(findings)
    _findings, checks = run(dns=bad("failed"))
    assert status(checks, "dns") == "failed"


def test_a_hostile_link_name_in_resolvectl_is_skipped():
    hostile = DNS_HOME + "\nLink 9 (wlan0\u202e;rm)\nCurrent DNS Server: 203.0.113.9\n"
    findings, _checks = run(dns=good(hostile))
    assert "\u202e" not in text_of(findings) and "rm" not in rules(findings)["recon.here.dns"].title


# ---- 2. Listeners


def test_a_service_on_every_address_with_the_firewall_off_is_a_medium_finding():
    finding = rules(run(listeners=good(SSHD), firewall_state=good("not running\n"))[0])[
        "recon.here.listeners"
    ]
    assert finding.severity == "medium" and "sshd" in finding.detail
    assert "firewalld isn't running" in finding.detail


def test_a_service_the_firewall_does_not_open_is_low():
    findings, checks = run(listeners=good(SSHD))
    assert rules(findings)["recon.here.listeners"].severity == "low"
    assert status(checks, "firewall") == "ran"


def test_a_service_the_firewall_opens_is_medium_and_named():
    # Ports only: firewalld service files are read from disk, and tests never read the real machine.
    opened = run(listeners=good(SSHD), firewall_ports=good("22/tcp\n"))
    finding = rules(opened[0])["recon.here.listeners"]
    assert finding.severity == "medium" and "TCP 22 (sshd)" in finding.detail


def test_an_unknown_firewall_is_never_called_off():
    findings, checks = run(listeners=good(SSHD), firewall_state=bad("missing_program"))
    finding = rules(findings)["recon.here.listeners"]
    assert finding.severity == "medium"
    assert "couldn't tell" in finding.detail and "isn't running" not in finding.detail
    assert status(checks, "firewall") == "skipped"


def test_loopback_bridge_and_vpn_listeners_are_not_exposed():
    quiet = (
        "tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* uid:0 ino:1 sk:1 "
        "cgroup:/system.slice/cups.service\n"
        "tcp LISTEN 0 128 10.8.0.2:9000 0.0.0.0:* uid:0 ino:2 sk:2 cgroup:/system.slice/x.service\n"
        "tcp LISTEN 0 128 172.17.0.1:5000 0.0.0.0:* uid:0 ino:3 sk:3 "
        "cgroup:/system.slice/y.service\n"
        "udp UNCONN 0 0 0.0.0.0:40000 0.0.0.0:* uid:0 ino:4 sk:4 cgroup:/system.slice/z.service\n"
    )
    findings, _checks = run(**vpn(), listeners=good(quiet))
    finding = rules(findings)["recon.here.listeners"]
    assert finding.severity == "info" and finding.title.startswith("No service listens")
    assert "1 service listen only on this machine" in finding.detail


def test_a_hostile_unit_name_is_never_shown():
    hostile = (
        "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* uid:0 ino:1 sk:1 "
        "cgroup:/system.slice/\x1b[2Jevil.service\n"
    )
    findings, _checks = run(listeners=good(hostile))
    assert "\x1b" not in text_of(findings) and "unknown" in text_of(findings)


def test_unreadable_listeners_are_a_failed_check():
    findings, checks = run(listeners=bad("timeout"))
    assert status(checks, "listeners") == "failed"
    assert "recon.here.listeners" not in rules(findings)


# ---- 4. Gateway hardware address


def test_a_second_ipv4_address_with_the_router_hardware_address_is_a_possible_spoof():
    table = dump([neighbour("192.168.1.1"), neighbour("192.168.1.77", state="STALE")])
    findings, checks = run(neighbours=table)
    finding = rules(findings)["recon.here.gateway_mac"]
    assert finding.severity == "medium" and finding.confidence == "possible"
    assert "192.168.1.1" in finding.detail and "1 other IPv4 address" in finding.detail
    assert "Innocent causes" in finding.detail
    assert MAC not in text_of(findings)
    assert status(checks, "gateway") == "ran"


def test_an_ipv6_address_with_the_same_hardware_address_does_not_count():
    v6_same = {"dst": "fe80::1", "dev": "wlan0", "lladdr": MAC, "state": ["REACHABLE"]}
    findings, _checks = run(neighbours=dump([neighbour("192.168.1.1"), v6_same]))
    assert "recon.here.gateway_mac" not in rules(findings)


def test_distinct_hardware_addresses_are_a_clear_result():
    table = dump([neighbour("192.168.1.1"), neighbour("192.168.1.77", mac="02:00:00:00:00:99")])
    findings, checks = run(neighbours=table)
    assert "recon.here.gateway_mac" not in rules(findings)
    assert status(checks, "gateway") == "ran"


def test_a_router_missing_from_the_table_is_skipped_and_not_sent_a_packet():
    findings, checks = run(neighbours=dump([neighbour("192.168.1.77")]))
    assert "recon.here.gateway_mac" not in rules(findings)
    assert status(checks, "gateway") == "skipped"


def test_unreadable_neighbours_are_a_failed_check():
    findings, checks = run(neighbours=bad())
    assert status(checks, "gateway") == "failed"


def test_malformed_neighbour_json_is_a_failed_check_and_never_a_crash():
    findings, checks = run(neighbours=good("{not json"))
    assert status(checks, "gateway") == "failed"
    assert "recon.here.gateway_mac" not in rules(findings)


# ---- 6. Wi-Fi security


def wifi(security: str) -> dict:
    return good(f"*:Cafe:02\\:5a\\:11\\:22\\:33\\:44:{security}:70:6:2412 MHz\n")


def test_open_wep_and_wpa1_wifi_are_flagged_and_named_by_their_kind():
    assert rules(run(wifi=wifi(""))[0])["recon.here.wifi"].severity == "high"
    assert rules(run(wifi=wifi("WEP"))[0])["recon.here.wifi"].severity == "high"
    wpa1 = rules(run(wifi=wifi("WPA1"))[0])["recon.here.wifi"]
    assert wpa1.severity == "medium" and "WPA1" in wpa1.title


def test_wpa2_and_wpa3_are_a_clear_result_and_pmf_is_unsupported_unless_wpa3_only():
    findings, checks = run(wifi=wifi("WPA2 WPA3"))
    assert "recon.here.wifi" not in rules(findings)
    assert status(checks, "wifi") == "ran" and status(checks, "wifi_pmf") == "unsupported"
    _findings, checks = run(wifi=wifi("WPA3"))
    assert status(checks, "wifi_pmf") == "ran"


def test_missing_nmcli_is_unsupported_and_a_failed_list_is_failed():
    _findings, checks = run(wifi=bad("missing_program"))
    assert status(checks, "wifi") == "unsupported"
    _findings, checks = run(wifi=bad("timeout"))
    assert status(checks, "wifi") == "failed"


def test_not_being_on_wifi_is_not_a_finding():
    findings, checks = run(wifi=good(""))
    assert "recon.here.wifi" not in rules(findings)
    assert status(checks, "wifi") == "ran"


def test_a_hostile_network_name_is_never_kept_or_shown():
    hostile = good(f"*:{SSID}:02\\:5a\\:11\\:22\\:33\\:44::70:6:2412 MHz\n")
    findings, _checks = run(wifi=hostile)
    snapshot = here.assemble(build(wifi=hostile), NO_SYS)
    assert "guest" not in json.dumps(snapshot) and "\x1b" not in text_of(findings)
    assert rules(findings)["recon.here.wifi"].severity == "high"


# ---- Malformed and hostile input


def test_malformed_route_json_is_a_failed_check_not_a_crash():
    findings, checks = run(routes4=good("{not json"))
    assert status(checks, "routes") == "failed"
    assert rules(findings)["recon.here.facts"].title == "Athena couldn't read this machine's routes"


def test_hostile_text_in_route_and_protocol_fields_is_dropped_or_cleaned():
    routes = [
        {
            "dst": "default",
            "gateway": "192.168.1.1",
            "dev": "wlan0\x1b[31m",
            "protocol": "dhcp\u202e",
        },
        LAN,
    ]
    findings, _checks = run(routes4=routes)
    shown = text_of(findings)
    assert "\x1b" not in shown and "\u202e" not in shown
    assert rules(findings)["recon.here.facts"].title == "No default route"


def test_the_whole_report_is_clean_of_control_and_format_characters():
    hostile = {
        "dst": "0.0.0.0/1",
        "gateway": "192.168.1.1",
        "dev": "wlan0",
        "protocol": "dhcp\u202e",
    }
    findings, _checks = run(**vpn(routes=FULL_TUNNEL + [hostile]))
    shown = text_of(findings)
    assert "\x1b" not in shown and "\u202e" not in shown


def test_a_garbage_snapshot_section_does_not_crash_judge():
    for junk in ({}, {"routes": "x"}, {"routes": {"v4": 5}}, {"gateway": None}):
        findings, checks = here.judge(junk)
        assert isinstance(findings, list) and isinstance(checks, list)


def test_no_network_at_all_is_quiet_and_says_what_it_could_not_check():
    empty = {
        "routes4": dump([]),
        "routes6": dump([]),
        "links": dump([]),
        "addresses": dump([]),
        "neighbours": dump([]),
        "listeners": good(""),
        "firewall_state": bad("missing_program"),
        "firewall_services": bad("missing_program"),
        "firewall_ports": bad("missing_program"),
        "dns": bad("missing_program"),
        "wifi": bad("missing_program"),
    }
    findings, checks = here.judge(here.assemble(empty, NO_SYS))
    assert flagged(findings) == []
    assert rules(findings)["recon.here.facts"].title == "No default route"
    assert status(checks, "dns") == "unsupported" and status(checks, "wifi") == "unsupported"
    assert status(checks, "gateway") == "skipped"


def test_the_card_says_nothing_odd_only_when_nothing_is_flagged():
    findings, checks = run()
    lines = here.card(findings, checks)
    assert "Nothing odd seen in what Athena could read" in lines
    findings, checks = run(wifi=wifi(""))
    assert "to look at" in here.card(findings, checks)[1]


# ---- Collecting: only fixed, read-only commands, and nothing kept


def test_collect_runs_only_the_expected_fixed_read_only_commands():
    seen = []

    def fake(argv, timeout=None):
        seen.append(tuple(argv))
        return probe.ProbeResult(tuple(argv), "", 0)

    here.collect(run=fake, sys_root=NO_SYS)
    assert sorted(seen) == sorted(here.COMMANDS.values())
    assert all(argv in probe.ALLOWED for argv in seen)
    assert {argv[0] for argv in seen} <= {"ip", "ss", "firewall-cmd", "resolvectl", "nmcli"}
    assert ("ip", "-j", "route", "show", "table", "all") in seen
    assert ("ip", "-j", "-6", "route", "show", "table", "all") in seen


def test_firewalld_saying_not_running_on_stdout_with_a_failed_exit_is_kept():
    def fake(argv, timeout=None):
        if argv == ("firewall-cmd", "--state"):
            return probe.ProbeResult(argv, "not running\n", 252, "failed")
        return probe.ProbeResult(argv, "", 0)

    snapshot = here.collect(run=fake, sys_root=NO_SYS)
    assert snapshot["firewall"]["state"] == "off"


def test_the_router_hardware_address_and_network_name_are_never_saved():
    snapshot = here.assemble(build(wifi=wifi("WPA2")), NO_SYS)
    saved = json.dumps(snapshot)
    assert MAC not in saved and "lladdr" not in saved and "Cafe" not in saved
    assert "192.168.1.1" in saved  # The router's IP is named in text, so it may be kept.


def test_the_report_never_carries_the_router_hardware_address_or_name():
    changed = run(wifi=good(f"*:{SSID}:02\\:5a\\:11\\:22\\:33\\:44:WEP:70:6:2412 MHz\n"))
    assert MAC not in text_of(changed[0]) and "guest" not in text_of(changed[0])


# ---- The command line


@pytest.fixture
def fake_here(monkeypatch):
    monkeypatch.setattr(
        here, "collect", lambda: here.assemble(build(**vpn(dns=DNS_VPN_DEFAULT)), NO_SYS)
    )


def test_here_is_not_part_of_the_default_screen():
    assert "here" not in DEFAULT and "here" in SECTIONS


def test_here_prints_a_report_and_json(fake_here):
    result = runner.invoke(build_app(discover()), ["recon", "here", "--json", "--stable"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert any(f["rule"] == "recon.here.facts" for f in data["findings"])


def test_the_agent_format_leaves_out_hardware_addresses_and_names(fake_here):
    result = runner.invoke(build_app(discover()), ["recon", "here", "--format", "agent"])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("athena.agent/1 recon here")
    assert MAC not in result.stdout and "guest" not in result.stdout and "\x1b" not in result.stdout


def test_a_saved_snapshot_gives_the_same_report_and_is_private(fake_here, tmp_path):
    saved = tmp_path / "here.json"
    app = build_app(discover())
    first = runner.invoke(
        app, ["recon", "here", "--json", "--stable", "--save-snapshot", str(saved)]
    )
    again = runner.invoke(
        app, ["recon", "here", "--json", "--stable", "--from-snapshot", str(saved)]
    )
    assert first.exit_code == 0 and first.stdout == again.stdout
    assert oct(saved.stat().st_mode & 0o777) == "0o600"
    assert MAC not in saved.read_text() and "Cafe" not in saved.read_text()


def test_a_malformed_snapshot_file_is_refused(tmp_path):
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{not json")
    result = runner.invoke(
        build_app(discover()), ["recon", "here", "--json", "--from-snapshot", str(bad_file)]
    )
    assert result.exit_code == 1 and json.loads(result.stdout)["status"] == "error"


def test_every_rule_and_check_is_in_the_here_namespace():
    ra = dump([{"dst": "default", "gateway": "fe80::1", "dev": "wlan0", "protocol": "ra"}])
    findings, checks = run(**vpn(routes=FULL_TUNNEL), routes6=ra)
    assert findings and all(f.rule.startswith("recon.here.") for f in findings)
    assert all(check.id.startswith("recon.here.") for check in checks)
    assert section.check_id("here", "routes") == "recon.here.routes"


def test_waiting_for_an_address_is_not_a_service():
    findings, _checks = run(listeners=good(DHCP_CLIENT))
    assert "No service listens" in rules(findings)["recon.here.listeners"].title
