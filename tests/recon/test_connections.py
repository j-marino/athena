"""Connections (phase R3): grouping by program and owner, listeners, VPN and DNS rules.

Most tests feed the recorded outputs from this machine (tests/recon/fixtures) through `assemble`,
or through `collect` with a fake probe, so nothing here reads the real machine.
"""

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import asn, connections, report, section
from athena.safety import probe

runner = CliRunner()
RECORDED = {
    "sockets": "ss-tunae.txt",
    "processes": "ss-tunap.txt",
    "routes": "ip-route-default.json",
    "routes6": "ip-6-route-default.json",
    "links": "ip-link.json",
    "neighbours": "ip-neigh.json",
    "dns": "resolvectl-status.txt",
}
ACCOUNTS = (
    "root:x:0:0::/root:/bin/bash\nvalkey:x:964:964::/:/sbin/nologin\n"
    "systemd-resolve:x:193:193::/:/usr/sbin/nologin\nsam:x:1000:1000::/home/sam:/bin/bash\n"
)
# Remote addresses in the recorded ss output, and this machine's own.
REMOTE = ("203.0.113.1", "203.0.113.2", "203.0.113.3", "2001:db8:ff00::1", "2001:db8:ff01::2")
OWN = ("192.168.1.159", "2001:db8:0:1::4dc")


@pytest.fixture
def outputs(command_output):
    found = {
        name: {"stdout": command_output(file), "failure": ""} for name, file in RECORDED.items()
    }
    found["accounts"] = {"stdout": ACCOUNTS, "failure": ""}
    found["firewall_state"] = {"stdout": "running\n", "failure": ""}
    found["firewall_services"] = {"stdout": "dhcpv6-client ssh\n", "failure": ""}
    # Fedora Workstation's default zone, as on the machine the fixtures came from.
    found["firewall_ports"] = {"stdout": "1025-65535/tcp 1025-65535/udp\n", "failure": ""}
    return found


@pytest.fixture
def reader(owner_db):
    found, why = asn.open_database((owner_db,))
    assert found is not None, why
    return found


def fake_run(outputs):
    """A probe that answers from `outputs`, and refuses anything off the probe's list."""

    def run(argv, timeout=None):
        assert argv in probe.ALLOWED
        name = next(
            (name for name, command in connections.COMMANDS.items() if command == argv), None
        )
        if name is None:
            # Other sections' commands, since athena recon and the page read every section.
            return probe.ProbeResult(argv, "", None, "failed")
        source = outputs[name]
        return probe.ProbeResult(argv, source["stdout"], 0, source["failure"])

    return run


def judged(outputs, reader=None, why="missing", **extra):
    data = connections.assemble(outputs, reader, why, **extra)
    findings, checks = connections.judge(data)
    return data, {f.rule: f for f in findings}, findings, checks


def everywhere(findings):
    return {f.subject: f for f in findings if f.rule == "recon.net.listens_everywhere"}


def test_valkey_on_every_address_is_explained_with_a_fix(outputs, reader):
    _data, _rules, findings, _checks = judged(outputs, reader, "")
    valkey = everywhere(findings)["valkey.service"]
    assert valkey.severity == "medium" and valkey.confidence == "certain"
    assert "every address (IPv4 and IPv6) at TCP 6379" in valkey.detail
    assert "lets in TCP 6379" in valkey.detail and "running as valkey" in valkey.detail
    for part in ("Saw:", "Means:", "Do:"):
        assert part in valkey.detail
    assert "bind 127.0.0.1 -::1" in valkey.detail
    argvs = [action.argv for action in valkey.actions]
    assert ("sudoedit", "/etc/valkey/valkey.conf") in argvs
    assert ("sudo", "systemctl", "restart", "valkey.service") in argvs
    assert not any(action.safe_to_run for action in valkey.actions if action.needs_root)


def test_only_what_listens_on_every_address_counts(outputs, reader):
    _data, _rules, findings, _checks = judged(outputs, reader, "")
    found = everywhere(findings)
    # Postgres, CUPS and Ollama listen on loopback only, and Firefox's high UDP port is a client.
    assert set(found) == {
        "valkey.service",
        "sshd.service",
        "passim.service",
        "avahi-daemon.service",
        "systemd-resolved.service",
        "app-org.kde.kdeconnect.daemon@autostart.service",
    }
    assert found["sshd.service"].severity == "info"
    assert found["systemd-resolved.service"].severity == "low"
    assert "LLMNR" in found["systemd-resolved.service"].detail


def test_a_firewall_that_blocks_the_port_lowers_the_worry(outputs, reader):
    outputs["firewall_ports"]["stdout"] = ""
    valkey = everywhere(judged(outputs, reader, "")[2])["valkey.service"]
    assert valkey.severity == "low" and "probably can't reach it" in valkey.detail
    outputs["firewall_state"] = {"stdout": "not running\n", "failure": "failed"}
    valkey = everywhere(judged(outputs, reader, "")[2])["valkey.service"]
    assert valkey.severity == "medium" and "firewall is off" in valkey.detail


def test_without_firewalld_it_says_it_could_not_tell(outputs, reader):
    outputs["firewall_state"] = {"stdout": "", "failure": "missing_program"}
    _data, _rules, findings, checks = judged(outputs, reader, "")
    firewall = next(c for c in checks if c.id == "recon.connections.firewall")
    assert firewall.status == "skipped" and "can't say" in firewall.reason
    assert "couldn't tell" in everywhere(findings)["valkey.service"].detail


def test_connections_are_grouped_by_program_then_owner(outputs, reader):
    _data, rules, _findings, checks = judged(outputs, reader, "")
    summary = rules["recon.net.programs"]
    assert summary.title == "9 connections from 3 programs, to 2 organisations"
    assert "claude (in org.kde.konsole): 4 connections, to Example Hosting (3)" in summary.detail
    assert "firefox: 4 connections" in summary.detail
    assert "NetworkManager: 1 connection, to your router" in summary.detail
    assert summary.confidence == "likely"
    assert asn.CREDIT in summary.detail and asn.CREDIT in summary.confidence_basis
    assert {c.id: c.status for c in checks}["recon.connections.owners"] == "ran"


def test_without_the_owner_data_it_says_so_with_the_install_command(outputs):
    _data, rules, _findings, checks = judged(outputs, None, "missing")
    owners = next(c for c in checks if c.id == "recon.connections.owners")
    assert owners.status == "skipped" and "sudo dnf install dbip-lite-asn" in owners.reason
    finding = rules["recon.net.owner_data"]
    assert finding.actions[0].argv == asn.install_argv() and finding.actions[0].needs_network
    summary = rules["recon.net.programs"]
    assert summary.confidence == "certain" and asn.CREDIT not in summary.detail
    assert "unknown owner" in summary.detail


def test_the_snapshot_keeps_no_address_but_the_live_view_does(outputs, reader):
    saved = json.dumps(connections.assemble(outputs, reader, ""))
    for address in REMOTE + OWN + ("192.168.1.254", "00:00:5e:00:53:0a"):
        assert address not in saved
    assert "Example Hosting" in saved and '"router"' in saved
    live = connections.assemble(outputs, reader, "", addresses=True)
    shown = connections.live(live)
    assert ("firefox", "Example Hosting", "203.0.113.2", "tcp/443") in shown
    assert {entry[2] for entry in shown} >= set(REMOTE)


def test_a_socket_with_no_unit_and_no_process_is_never_guessed(outputs):
    outputs["sockets"]["stdout"] += (
        "udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* ino:4242 sk:1 <->\n"
        "tcp ESTAB 0 0 192.168.1.159:40000 203.0.113.9:443 ino:4243 sk:2 <->\n"
    )
    _data, rules, findings, _checks = judged(outputs)
    unknown = rules["recon.net.unknown_owner"]
    assert unknown.title == "2 sockets with an owner Athena couldn't see"
    assert "UDP 51820" in unknown.detail and "won't guess" in unknown.detail
    assert unknown.actions[0].needs_root
    assert "" not in everywhere(findings) and "unknown" not in everywhere(findings)


def test_closing_sockets_are_counted_not_judged(outputs):
    data, rules, _findings, _checks = judged(outputs)
    assert data["sockets"]["closing"] == 32
    assert "recon.net.unknown_owner" not in rules


def test_plain_text_ports_are_only_possible(outputs):
    outputs["sockets"]["stdout"] += (
        "tcp ESTAB 0 0 192.168.1.159:40000 203.0.113.9:80 uid:1000 ino:9 sk:3 "
        "cgroup:/user.slice/user-1000.slice/user@1000.service/app.slice/curl.scope <->\n"
    )
    rules = judged(outputs)[1]
    plain = rules["recon.net.plain_text"]
    assert plain.confidence == "possible" and "HTTP (port 80)" in plain.detail


VPN_LINKS = json.dumps(
    [
        {"ifname": "wlp2s0", "flags": ["UP"], "linkinfo": None},
        {"ifname": "wg0", "flags": ["POINTOPOINT", "UP"], "linkinfo": {"info_kind": "wireguard"}},
    ]
)


def test_ipv6_going_around_the_vpn_is_a_leak(outputs):
    outputs["links"]["stdout"] = VPN_LINKS
    outputs["routes"]["stdout"] = '[{"dst":"default","dev":"wg0","flags":[]}]'
    rules = judged(outputs)[1]
    leak = rules["recon.vpn.ipv6_outside"]
    assert leak.severity == "high" and "wlp2s0" in leak.detail and "wg0" in leak.detail
    assert "recon.vpn.off" not in rules


def test_a_vpn_that_carries_both_is_fine(outputs):
    outputs["links"]["stdout"] = VPN_LINKS
    outputs["routes"]["stdout"] = '[{"dst":"default","dev":"wg0","flags":[]}]'
    outputs["routes6"]["stdout"] = '[{"dst":"default","dev":"wg0","flags":[]}]'
    _data, rules, findings, checks = judged(outputs)
    assert "recon.vpn.on" in rules and "recon.vpn.ipv6_outside" not in rules
    assert connections.card(findings, checks)[2].startswith("VPN on")


def test_a_vpn_with_its_own_routing_table_is_unsupported_not_fine(outputs):
    outputs["links"]["stdout"] = VPN_LINKS
    _data, rules, _findings, checks = judged(outputs)
    vpn = next(c for c in checks if c.id == "recon.connections.vpn")
    assert vpn.status == "unsupported" and "own table" in vpn.reason
    assert not {"recon.vpn.on", "recon.vpn.off", "recon.vpn.ipv6_outside"} & set(rules)


def test_no_vpn_is_information_only(outputs):
    rules = judged(outputs)[1]
    assert rules["recon.vpn.off"].severity == "info"


def test_a_second_way_out_or_a_usb_network_card_is_pointed_out(outputs, tmp_path):
    outputs["routes"]["stdout"] = (
        '[{"dst":"default","dev":"wlp2s0"},{"dst":"default","dev":"usb0","metric":100}]'
    )
    usb = tmp_path / "devices" / "usb1" / "1-1:1.0"
    usb.mkdir(parents=True)
    (tmp_path / "bus" / "usb").mkdir(parents=True)
    (usb / "subsystem").symlink_to(tmp_path / "bus" / "usb")
    (tmp_path / "class" / "net" / "usb0").mkdir(parents=True)
    (tmp_path / "class" / "net" / "usb0" / "device").symlink_to(usb)
    rules = judged(outputs, sys_root=tmp_path)[1]
    route = rules["recon.net.new_route"]
    assert "USB network" in route.title and "recon.usb.adds_network" in route.detail


def test_dns_to_the_router_and_unencrypted(outputs):
    data, rules, _findings, _checks = judged(outputs)
    assert data["dns"]["current"] == {"place": "router", "owner": ""}
    assert data["dns"]["servers"][1]["place"] == "local"  # The router's IPv6, in our own /64.
    assert rules["recon.dns.router"].title == "Your name lookups go to your router"
    unencrypted = rules["recon.dns.unencrypted"]
    assert "DNSOverTLS=yes" in unencrypted.detail and "no/unsupported" in unencrypted.detail


def test_encrypted_dns_to_a_public_service(outputs, reader):
    outputs["dns"]["stdout"] = (
        "Global\n       Protocols: +DNSOverTLS DNSSEC=yes/supported\n\n"
        "Link 2 (wlp2s0)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute "
        "+DNSOverTLS\nCurrent DNS Server: 203.0.113.53#dns.example\n"
        "       DNS Servers: 203.0.113.53#dns.example\n     Default Route: yes\n"
    )
    data, rules, _findings, _checks = judged(outputs, reader, "")
    assert "dns.example" not in json.dumps(data) and "203.0.113.53" not in json.dumps(data)
    assert rules["recon.dns.provider"].title == "Your name lookups go to Example Hosting"
    assert "recon.dns.unencrypted" not in rules and "recon.dns.router" not in rules


def test_without_resolved_dns_is_unsupported(outputs):
    outputs["dns"] = {"stdout": "", "failure": "missing_program"}
    checks = judged(outputs)[3]
    dns = next(c for c in checks if c.id == "recon.connections.dns")
    assert dns.status == "unsupported"


def test_when_ss_fails_nothing_is_claimed(outputs):
    outputs["sockets"] = {"stdout": "", "failure": "timeout"}
    _data, _rules, findings, checks = judged(outputs)
    assert findings == [] and [c.status for c in checks] == ["failed"]
    assert connections.card(findings, checks) == ["Couldn't read connections"]
    assert section.state(checks) == section.NOT_CHECKED


def test_the_card_names_the_count_the_worry_and_the_vpn(outputs, reader):
    _data, _rules, findings, checks = judged(outputs, reader, "")
    assert connections.card(findings, checks) == [
        "9 connections from 3 programs, to 2 organisations",
        "6 listen on every address, 1 worth fixing",
        "No VPN. DNS: your router",
    ]
    assert section.state(checks) == section.CHECKED


def test_the_same_snapshot_gives_the_same_findings(outputs, reader):
    data = connections.assemble(outputs, reader, "")
    first = [f.to_dict() for f in connections.judge(json.loads(json.dumps(data)))[0]]
    again = [f.to_dict() for f in connections.judge(json.loads(json.dumps(data)))[0]]
    assert first == again


def test_every_finding_says_what_was_seen_what_it_means_and_what_to_do(outputs, reader):
    outputs["links"]["stdout"] = VPN_LINKS
    outputs["routes"]["stdout"] = '[{"dst":"default","dev":"wg0"},{"dst":"default","dev":"x"}]'
    outputs["sockets"]["stdout"] += "udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* ino:4242 sk:1 <->\n"
    findings = judged(outputs, None, "missing")[2] + judged(outputs, reader, "")[2]
    assert len({f.rule for f in findings}) >= 8
    for finding in findings:
        for part in ("Saw:", "Means:", "Do:"):
            assert part in finding.detail, (finding.rule, part)


def test_untrusted_names_stay_text_and_never_reach_a_command(outputs):
    outputs["processes"]["stdout"] = outputs["processes"]["stdout"].replace(
        '"firefox"', '"[bold]fire\\x1b"'
    )
    outputs["sockets"]["stdout"] = outputs["sockets"]["stdout"].replace(
        "valkey.service", "valkey;rm -rf ~.service"
    )
    _data, _rules, findings, _checks = judged(outputs)
    assert all("[bold]" not in " ".join(a.argv) for f in findings for a in f.actions)
    assert not any("rm -rf" in " ".join(a.argv) for f in findings for a in f.actions)


def test_collect_uses_only_listed_probes_and_the_live_view_reads_less(outputs, owner_db):
    seen = []

    def run(argv, timeout=None):
        seen.append(argv)
        return fake_run(outputs)(argv)

    data = connections.collect(run=run, paths=(owner_db,))
    assert set(seen) == set(connections.COMMANDS.values())
    assert data["owners"]["status"] == "ok" and data["owners"]["built"] == "2025-11-01"
    seen.clear()
    connections.collect(addresses=True, run=run, paths=(owner_db,))
    assert ("firewall-cmd", "--state") not in seen and ("ss", "-H", "-tunae") in seen


def test_new_probe_commands_are_on_the_list():
    assert ("ss", "-H", "-tulne") in probe.RECON and ("firewall-cmd", "--list-ports") in probe.RECON


@pytest.fixture
def recorded_machine(monkeypatch, outputs, owner_db):
    """`athena recon connections` reading the recorded outputs instead of this machine."""
    monkeypatch.setattr(probe, "run", fake_run(outputs))
    monkeypatch.setattr(asn, "PATHS", (owner_db,))
    return outputs


def test_the_cli_shows_owners_and_credits_db_ip(recorded_machine):
    app = build_app(discover())
    data = json.loads(runner.invoke(app, ["recon", "connections", "--json"]).stdout)
    rules = {finding["rule"] for finding in data["findings"]}
    assert {"recon.net.programs", "recon.net.listens_everywhere", "recon.dns.router"} <= rules
    assert asn.CREDIT in json.dumps(data)
    assert not [address for address in REMOTE if address in json.dumps(data)]
    text = runner.invoke(app, ["recon", "connections"]).stdout
    assert "valkey listens on every address" in text and asn.CREDIT in text


def test_watch_refuses_to_save(recorded_machine, tmp_path):
    app = build_app(discover())
    result = runner.invoke(
        app, ["recon", "connections", "--watch", "--save-snapshot", str(tmp_path / "s.json")]
    )
    assert result.exit_code == 2 and not (tmp_path / "s.json").exists()


def _files_under(*roots: Path) -> list[Path]:
    return [path for root in roots for path in root.rglob("*") if path.is_file()]


def test_a_remote_address_is_never_written_anywhere(recorded_machine, tmp_path, monkeypatch):
    from athena.tools.recon import cli_connections

    planted = "203.0.113.77"
    recorded_machine["sockets"]["stdout"] += (
        f"tcp ESTAB 0 0 192.168.1.159:40001 {planted}:443 uid:1000 ino:77 sk:4 "
        "cgroup:/user.slice/user-1000.slice/user@1000.service/app.slice/app-planted.scope <->\n"
    )
    app = build_app(discover())
    snapshot = tmp_path / "snapshot.json"
    for arguments in (
        ["recon", "connections", "--save-snapshot", str(snapshot)],
        ["recon", "connections", "--json", "--save-snapshot", str(snapshot)],
        ["recon", "--save-snapshot", str(snapshot)],
    ):
        result = runner.invoke(app, arguments)
        assert result.exit_code == 0, result.output
        assert planted not in result.stdout  # Not even on screen, outside the live view.
    # The live view shows it, and then it's gone.
    ticks = []

    def sleep(seconds):
        ticks.append(seconds)
        if len(ticks) > 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli_connections.time, "sleep", sleep)
    watched = runner.invoke(app, ["recon", "connections", "--watch"])
    assert (
        watched.exit_code == 0
        and planted in watched.stdout
        and "Nothing was kept" in watched.stdout
    )
    home = Path(os.environ["HOME"]).parent  # Every XDG folder and HOME, from tests/conftest.py.
    written = _files_under(home, tmp_path)
    assert snapshot in written
    for path in written:
        assert planted.encode() not in path.read_bytes(), path


def test_watch_prints_what_started_and_stopped(outputs, owner_db, capsys):
    from athena.tools.recon import cli_connections

    reads = [connections.assemble(outputs, asn.open_database((owner_db,))[0], "", addresses=True)]
    moved = {
        name: {**source, "stdout": source["stdout"].replace("203.0.113.2:", "203.0.113.5:")}
        for name, source in outputs.items()
    }
    reads.append(connections.assemble(moved, asn.open_database((owner_db,))[0], "", addresses=True))
    calls = iter(reads)
    ticks = []

    def sleep(seconds):
        ticks.append(seconds)
        if len(ticks) > 1:
            raise KeyboardInterrupt

    cli_connections.follow(sleep, lambda: next(calls))
    printed = capsys.readouterr().out
    assert "+ firefox: Example Hosting, 203.0.113.5 tcp/443" in printed
    assert "- firefox: Example Hosting, 203.0.113.2 tcp/443" in printed
    assert ticks == [cli_connections.WATCH_SECONDS] * 2


async def test_the_page_shows_the_connections_card(monkeypatch, outputs, owner_db):
    from textual.app import App

    from athena.tools.recon.pane import ReconPane

    data = connections.assemble(outputs, asn.open_database((owner_db,))[0], "")
    monkeypatch.setattr(connections, "collect", lambda: data)

    class Host(App):
        def compose(self):
            yield ReconPane()

    app = Host()

    def screen() -> str:
        return "\n".join(strip.text for strip in app.screen._compositor.render_strips())

    async with app.run_test(size=(100, 40)) as pilot:
        for _ in range(60):
            await pilot.pause(0.05)
            # The findings list fills after the cards, so wait for the card's own lines.
            if "9 connections" in screen() and "6 listen on every address" in screen():
                break
        assert "9 connections from 3 programs" in screen()
        assert "6 listen on every address" in screen()
        # The other sections' findings fill the list too, so show only this card's.
        app.query_one("#recon-card-connections").action_choose()
        await pilot.pause(0.1)
        assert "valkey listens on every address" in screen()


def test_the_report_combines_with_the_other_sections(outputs, reader):
    snapshot = {
        "schema": report.SNAPSHOT_SCHEMA,
        "host": {},
        "sections": {"connections": connections.assemble(outputs, reader, "")},
    }
    card = next(c for c in report.cards(report.judge(snapshot)) if c.name == "connections")
    assert card.state == section.CHECKED and card.lines[0].startswith("9 connections")
