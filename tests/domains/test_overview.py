import json
import os
import pwd
import re
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.system.overview import collect, root_collect, rules
from athena.safety import probe

runner = CliRunner()
NOW = "2026-12-09T12:00:00+00:00"


def bluez(powered=True, discoverable=False, phone=True):
    def value(data):
        return {"type": "x", "data": data}

    objects = {"/org/bluez/hci0": {"org.bluez.Adapter1": {"Powered": value(powered)}}}
    objects["/org/bluez/hci0"]["org.bluez.Adapter1"]["Discoverable"] = value(discoverable)
    if phone:
        objects["/org/bluez/hci0/dev"] = {
            "org.bluez.Device1": {
                "Alias": value("Sam's phone"),
                "Connected": value(True),
                "Paired": value(True),
            }
        }
    return json.dumps({"type": "a{oa{sa{sv}}}", "data": [objects]})


def snapshot(**stdout):
    base = dict.fromkeys(collect.COMMANDS, "")
    base.update(
        ssh_active="active\n",
        ssh_enabled="enabled\n",
        firewall_state="running\n",
        firewall_services="dhcpv6-client ssh\n",
        passwd="root:x:0:0::/root:/bin/bash\nsam:x:1000:1000::/home/sam:/bin/bash\n"
        "daemon:x:2:2::/:/sbin/nologin\n",
        group="wheel:x:10:sam\ndocker:x:990:sam\n",
        connections="Home\\:Net:802-11-wireless:wlp2s0:activated\nlo:loopback:lo:activated\n",
        wifi="*:WPA2\n :WPA1\n",
        routes='[{"dst":"default","gateway":"192.168.1.1","dev":"wlp2s0"}]',
        rfkill='{"rfkilldevices":[{"type":"bluetooth","soft":"unblocked","hard":"unblocked"}]}',
        bluetooth=bluez(),
        listening="tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 5 127.0.0.1:631 0.0.0.0:*\n",
        selinux="Enforcing\n",
        secure_boot="SecureBoot enabled\n",
        disks='{"blockdevices":[{"name":"a","fstype":null,"children":[{"fstype":"crypto_LUKS"}]}]}',
        df="Mounted on Use%\n/ 40%\n",
        ntp="NTPSynchronized=yes\n",
        kernel="7.0.0\n",
        kernels="kernel-7.0.0 Mon\n",
        failed_system="[]",
        failed_user="[]",
        memory_by_program="1048576 firefox\n1048576 firefox\n524288 code\n",
        firewall_log="off\n",
        journal_size="Archived and active journals take up 50.0M in the file system.\n",
    )
    base.update(stdout)
    return {
        "schema": collect.SNAPSHOT_SCHEMA,
        "kind": "overview",
        "collected_at": NOW,
        "host": {"os_id": "fedora", "os_version": "45", "arch": "x86_64", "init": "systemd"},
        "user": "sam",
        "sources": {
            name: {"argv": [], "exit_code": 0, "failure": "", "stdout": text}
            for name, text in base.items()
        },
        "files": {
            "meminfo": "MemTotal: 16000000 kB\nMemAvailable: 8000000 kB\n",
            "uptime": "3600.0 100.0\n",
            "pressure_cpu": "some avg10=0.0 avg60=1.00 avg300=0.0 total=1\n",
            "pressure_memory": "full avg10=0.0 avg60=0.00 avg300=0.0 total=1\n",
            "pressure_io": "some avg10=0.0 avg60=0.00 avg300=0.0 total=1\n",
            "nsswitch": "passwd: files systemd\n",
        },
        "packages": {"cache_updated": NOW, "sources": {}},
        "authorized_keys": [],
        "screen_lock": "",
        "backup_tools": ["restic"],
        "trusted_networks": [],
        "root": None,
    }


def found(snap, section=()):
    return rules.report(snap, tuple(section) if section else ())


def by_rule(snap):
    return {f.rule: f for f in found(snap).findings}


def fail(snap, name, reason="missing_program"):
    snap["sources"][name].update(failure=reason, stdout="")
    return snap


def test_ssh_reachable_needs_attention_and_says_how_to_stop_it():
    finding = by_rule(snapshot())["ssh.reachable"]
    assert finding.severity == "medium"
    [stop] = finding.actions
    assert stop.needs_root and stop.effect == "system_change" and not stop.safe_to_run
    assert stop.undo == ("sudo", "systemctl", "enable", "--now", "sshd")


def test_ssh_off_is_only_information():
    rule = by_rule(snapshot(ssh_active="inactive\n"))
    assert rule["ssh.off"].severity == "info" and "ssh.reachable" not in rule


def test_what_needs_root_is_reported_and_never_guessed():
    report = found(snapshot(), ("ssh",))
    skipped = {c.id: c.reason for c in report.checks if c.status == "skipped"}
    assert skipped == {"ssh.settings": "needs_root", "ssh.other_keys": "needs_root"}
    assert report.status == "partial"
    assert not any(f.rule in ("ssh.password_login", "ssh.root_login") for f in report.findings)


def with_root(**data):
    snap = snapshot()
    snap["root"] = {
        "schema": collect.ROOT_SCHEMA,
        "collected_at": data.pop("collected_at", NOW),
        "sshd": data.pop("sshd", "permitrootlogin yes\npasswordauthentication yes\n"),
        "keys": data.pop("keys", {"sam": [], "other": [{"type": "ssh-ed25519"}]}),
        "empty_passwords": data.pop("empty_passwords", ["guest"]),
    }
    return snap


def test_collected_data_answers_who_can_get_in():
    rule = by_rule(with_root())
    assert rule["ssh.root_login"].severity == "high"
    assert rule["ssh.password_login"].severity == "medium"
    assert "other (1)" in rule["ssh.other_keys"].detail
    assert "guest" in rule["accounts.empty_passwords"].title
    assert "from today" in rule["ssh.root_login"].confidence_basis


def test_passwords_on_public_wifi_is_the_serious_combination():
    assert by_rule(with_root())["ssh.reachable"].severity == "medium", "Home Wi-Fi with a password"
    snap = with_root()
    snap["sources"]["wifi"]["stdout"] = "*:\n"
    assert by_rule(snap)["ssh.reachable"].severity == "high"
    snap["trusted_networks"] = ["Home:Net"]
    assert by_rule(snap)["ssh.reachable"].severity == "medium"


def test_old_collected_data_is_ignored():
    rule = by_rule(with_root(collected_at="2026-10-01T00:00:00+00:00"))
    assert "ssh.root_login" not in rule


def test_collected_data_from_the_future_is_ignored():
    assert "ssh.root_login" not in by_rule(with_root(collected_at="2030-01-01T00:00:00+00:00"))


def test_docker_is_explained_as_root_equivalent():
    finding = by_rule(snapshot())["accounts.docker_group"]
    assert finding.severity == "medium" and "as good as having root" in finding.detail


def test_passwordless_sudo_is_noticed():
    assert "accounts.passwordless_sudo" in by_rule(snapshot(sudo_self="(ALL) NOPASSWD: ALL\n"))
    assert "accounts.passwordless_sudo" not in by_rule(snapshot(sudo_self=""))


def test_directory_accounts_are_admitted():
    snap = snapshot()
    snap["files"]["nsswitch"] = "passwd: files sss\n"
    finding = by_rule(snap)["accounts.logins"]
    assert finding.confidence == "likely" and "directory service" in finding.detail


def test_escaped_network_names_are_read_properly():
    assert by_rule(snapshot())["net.current"].title == "On Wi-Fi: Home:Net"


@pytest.mark.parametrize(
    "security, rule, severity",
    [
        ("", "net.wifi.open", "high"),
        ("--", "net.wifi.open", "high"),
        ("WEP", "net.wifi.weak", "medium"),
        ("WPA1", "net.wifi.weak", "medium"),
    ],
)
def test_weak_wifi_is_warned_about(security, rule, severity):
    assert by_rule(snapshot(wifi=f"*:{security}\n"))[rule].severity == severity


@pytest.mark.parametrize("security", ["WPA2", "WPA3", "WPA1 WPA2", "WPA2 802.1X"])
def test_good_wifi_is_not_warned_about(security):
    rule = by_rule(snapshot(wifi=f"*:{security}\n"))
    assert "net.wifi.open" not in rule and "net.wifi.weak" not in rule


def test_a_protected_network_gets_no_warning_at_all():
    """Being on someone's password-protected Wi-Fi is fine. Only open networks are warned about."""
    network = found(snapshot(wifi="*:WPA2\n"), ("network",))
    assert [f.rule for f in network.findings] == ["net.current"]
    assert network.findings[0].severity == "info"


def test_trusting_an_open_network_softens_the_warning():
    snap = snapshot(wifi="*:\n")
    snap["trusted_networks"] = ["Home:Net"]
    rule = by_rule(snap)
    assert "net.wifi.open" not in rule and rule["net.wifi.trusted_open"].severity == "low"


def test_open_wifi_names_what_your_firewall_lets_in():
    detail = by_rule(snapshot(wifi="*:\n"))["net.wifi.open"].detail
    assert "lets these in from this network: ssh" in detail


def test_a_strange_network_name_never_reaches_a_command():
    name = "x$(rm -rf ~)"
    connections = f"{name}:802-11-wireless:w:activated\n"
    finding = by_rule(snapshot(connections=connections, wifi="*:\n"))["net.wifi.open"]
    for action in finding.actions:
        assert name not in action.argv


def test_safe_network_names_can_be_disconnected_by_you():
    connections = "Cafe:802-11-wireless:w:activated\n"
    [action] = by_rule(snapshot(connections=connections, wifi="*:\n"))["net.wifi.open"].actions
    assert action.argv == ("nmcli", "connection", "down", "Cafe") and not action.safe_to_run


def test_a_vpn_softens_the_open_wifi_warning():
    connections = "Cafe:802-11-wireless:w:activated\nwork:vpn:tun0:activated\n"
    finding = by_rule(snapshot(connections=connections, wifi="*:\n"))["net.wifi.open"]
    assert finding.severity == "medium" and "VPN" in finding.detail


def attempt_lines(count, address="8.8.8.8"):
    return "".join(
        f"Failed password for invalid user admin from {address} port 1 ssh2\n" for _ in range(count)
    )


def test_a_few_failures_on_the_home_network_are_a_small_note():
    finding = by_rule(snapshot(log_ssh=attempt_lines(2, "192.168.1.5")))["activity.ssh_failed"]
    assert finding.severity == "low" and "admin" in finding.detail


def test_outside_or_repeated_guessing_needs_attention():
    assert by_rule(snapshot(log_ssh=attempt_lines(1)))["activity.ssh_failed"].severity == "medium"
    many = attempt_lines(25, "192.168.1.5")
    assert by_rule(snapshot(log_ssh=many))["activity.ssh_failed"].severity == "medium"
    assert by_rule(snapshot(log_ssh=attempt_lines(300)))["activity.ssh_failed"].severity == "high"


def test_a_login_after_failures_from_that_address_is_serious():
    log = attempt_lines(3) + "Accepted password for sam from 8.8.8.8 port 1 ssh2\n"
    assert by_rule(snapshot(log_ssh=log))["activity.ssh_broke_in"].severity == "high"


def test_an_outside_password_login_is_flagged_but_a_key_from_home_is_not():
    log = "Accepted password for sam from 8.8.8.8 port 1 ssh2\n"
    assert "activity.ssh_outside_password" in by_rule(snapshot(log_ssh=log))
    home = "Accepted publickey for sam from 192.168.1.5 port 1 ssh2\n"
    rule = by_rule(snapshot(log_ssh=home))
    assert "activity.ssh_outside_password" not in rule and "activity.ssh_broke_in" not in rule


def test_defence_is_only_ever_offered_never_done():
    [install] = by_rule(snapshot(log_ssh=attempt_lines(1)))["activity.ssh_failed"].actions
    assert not install.safe_to_run and install.needs_root and install.undo
    assert (
        "doesn't block anything by itself"
        in by_rule(snapshot(log_ssh=attempt_lines(1)))["activity.ssh_failed"].detail
    )


def test_failed_sudo_is_noticed():
    assert (
        by_rule(snapshot(log_sudo="sam : 3 incorrect password attempts\n"))[
            "activity.sudo_failed"
        ].severity
        == "low"
    )
    refused = "mal : user NOT in sudoers ; COMMAND=/bin/sh\n"
    assert by_rule(snapshot(log_sudo=refused))["activity.sudo_failed"].severity == "medium"


def test_quiet_logs_are_only_called_quiet_if_they_could_be_read():
    assert "activity.quiet" in by_rule(snapshot())
    report = found(snapshot(group="wheel:x:10:other\n"), ("activity",))
    assert report.findings == ()
    assert {c.id: c.reason for c in report.checks} == {"activity.logs": "cannot_read_logs"}


def quiet_log(snap, name, code=1, failure="failed"):
    """What journalctl gives when nothing matches: it exits with 1 and prints nothing."""
    snap["sources"][name].update(failure=failure, exit_code=code, stdout="")
    return snap


def test_a_search_that_found_nothing_is_an_answer():
    snap = quiet_log(quiet_log(snapshot(), "log_ssh"), "log_sudo")
    assert "activity.quiet" in by_rule(snap)


@pytest.mark.parametrize("name", ["log_ssh", "log_sudo"])
@pytest.mark.parametrize("code, failure", [(None, "missing_program"), (None, "timeout")])
def test_a_log_that_was_not_read_is_never_called_quiet(name, code, failure):
    report = found(quiet_log(snapshot(), name, code, failure), ("activity",))
    assert report.findings == ()
    assert {c.id: (c.status, c.reason) for c in report.checks}["activity.logs"] == (
        "failed",
        failure,
    )


def test_no_journal_looks_like_no_matches_so_its_size_decides():
    size = "Archived and active journals take up 0B in the file system.\n"
    snap = quiet_log(quiet_log(snapshot(journal_size=size), "log_ssh"), "log_sudo")
    report = found(snap, ("activity",))
    assert report.findings == () and report.checks[0].reason == "no_journal"
    # What was found still counts, even when another log couldn't be read.
    snap = fail(snapshot(log_ssh=attempt_lines(3)), "log_sudo")
    assert "activity.ssh_failed" in by_rule(snap)


def test_ssh_is_only_off_if_systemd_said_so():
    stopped = snapshot()
    stopped["sources"]["ssh_active"].update(stdout="inactive\n", exit_code=3, failure="failed")
    assert "ssh.off" in by_rule(stopped)
    # systemd is installed but isn't what started this machine, so it names no state.
    for reason in ("failed", "timeout"):
        report = found(fail(snapshot(), "ssh_active", reason), ("ssh",))
        assert not any(f.rule == "ssh.off" for f in report.findings)
        assert {c.id: c.status for c in report.checks}["ssh.server"] == "failed"
    half = snapshot(ssh_active="inactive\n")
    half["sources"]["ssh_socket_active"] = {"exit_code": 1, "failure": "failed", "stdout": ""}
    assert "ssh.off" not in by_rule(half)


ALL_CLEAR = re.compile(r"^(No|Nothing|Not)\b|\b(?<!switched )(off|none|nobody)\b", re.I)


@pytest.mark.parametrize("name", sorted(collect.COMMANDS))
def test_a_failed_source_never_adds_an_all_clear(name):
    """Whatever fails, nothing may newly be called off, none or absent because of it."""
    before = {f.title for f in found(snapshot()).findings}
    for reason in ("failed", "timeout", "missing_program"):
        snap = fail(snapshot(), name, reason)
        snap["sources"][name]["exit_code"] = None
        new = {f.title for f in found(snap).findings} - before
        assert not [title for title in new if ALL_CLEAR.search(title)], reason


def test_wifi_whose_protection_was_not_read_is_neither_open_nor_safe():
    report = found(fail(snapshot(), "wifi"), ("network",))
    [current] = report.findings
    assert "couldn't be read" in current.detail and "nothing to worry about" not in current.detail
    assert any(c.id == "network.wifi_security" and c.status == "failed" for c in report.checks)


def test_odd_answers_are_not_read_as_no():
    bare = '{"blockdevices":[{"name":"a","fstype":null}]}'
    rule = by_rule(snapshot(disks=bare, secure_boot="Platform is in Setup Mode\n", rfkill="?"))
    assert not {"sec.disk_encryption", "sec.secure_boot", "bt.absent"} & set(rule)


def test_blocked_traffic_is_only_known_if_the_firewall_logs_it():
    report = found(snapshot(), ("activity",))
    assert {c.id: c.reason for c in report.checks}["activity.firewall_blocks"] == (
        "firewall_not_logging"
    )


def test_many_ports_from_one_address_looks_like_a_scan():
    log = "".join(f"filter_IN_REJECT: IN=w SRC=8.8.8.8 DST=1 DPT={p}\n" for p in range(20, 40))
    finding = by_rule(snapshot(firewall_log="unicast\n", log_firewall=log))["activity.port_scan"]
    assert finding.severity == "medium" and "8.8.8.8" in finding.detail
    few = "filter_IN_REJECT: IN=w SRC=8.8.8.8 DST=1 DPT=22\n"
    assert "activity.port_scan" not in by_rule(snapshot(firewall_log="unicast\n", log_firewall=few))


def test_hostile_text_in_a_log_never_reaches_a_command():
    log = "Failed password for $(reboot) from 8.8.8.8 port 1 ssh2\n"
    finding = by_rule(snapshot(log_ssh=log))["activity.ssh_failed"]
    assert all("reboot" not in " ".join(action.argv) for action in finding.actions)
    assert finding.contains_external_text


def test_watching_reports_only_what_is_new_since_it_started():
    from athena.domains.system.overview import watch

    states = [
        snapshot(log_ssh=attempt_lines(2)),
        snapshot(log_ssh=attempt_lines(2)),
        snapshot(log_ssh=attempt_lines(5)),
        snapshot(log_ssh=attempt_lines(5), wifi="*:\n"),
    ]
    reads = iter(states)
    seen = watch.watch(lambda _seconds: None, lambda: next(reads))
    assert next(seen) == []
    assert [f.rule for f in next(seen)] == ["activity.ssh_failed"]
    assert "net.wifi.open" in [f.rule for f in next(seen)]


def test_watching_never_changes_anything():
    source = (Path(rules.__file__).parent / "watch.py").read_text()
    assert "subprocess" not in source and "Action(" not in source


def test_only_ports_beyond_this_machine_count():
    finding = by_rule(snapshot())["ports.listening"]
    assert "TCP: 22." in finding.detail and "631" not in finding.detail


def test_open_ports_are_named_by_their_unit_without_root():
    owners = (
        "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:1 sk:1 cgroup:/system.slice/sshd.service <->\n"
        "tcp LISTEN 0 5 127.0.0.1:631 0.0.0.0:* ino:2 sk:2 cgroup:/system.slice/cups.service <->\n"
    )
    finding = by_rule(snapshot(listening_owners=owners))["ports.listening"]
    assert "Owned by: sshd (TCP 22)." in finding.detail
    assert "cups" not in finding.detail and "needs root" not in finding.detail
    # An older snapshot, without the source, says what root would add, as before.
    snap = snapshot()
    del snap["sources"]["listening_owners"]
    assert "needs root" in by_rule(snap)["ports.listening"].detail


def test_an_open_port_with_the_firewall_off_needs_attention():
    snap = snapshot(firewall_state="not running\n", firewall_services="")
    assert by_rule(snap)["ports.listening"].severity == "medium"
    assert by_rule(snap)["sec.firewall"].severity == "medium"


def test_bluetooth_lists_what_is_connected():
    assert "Sam's phone" in by_rule(snapshot())["bt.on"].detail


def test_bluetooth_that_could_not_be_asked_is_not_called_empty():
    report = found(fail(snapshot(), "bluetooth", "timeout"), ("bluetooth",))
    [finding] = report.findings
    assert finding.title == "Bluetooth isn't switched off"
    assert {c.id: c.status for c in report.checks}["bluetooth.devices"] == "failed"


def test_bluetooth_powered_off_and_discoverable():
    assert "bt.off" in by_rule(snapshot(bluetooth=bluez(powered=False)))
    assert (
        by_rule(snapshot(bluetooth=bluez(discoverable=True)))["bt.discoverable"].severity == "low"
    )


def test_no_bluetooth_radio_is_fine():
    assert "bt.absent" in by_rule(snapshot(rfkill='{"rfkilldevices":[]}'))


def test_encryption_is_found_inside_nested_devices():
    assert by_rule(snapshot())["sec.disk_encryption"].severity == "info"
    plain = '{"blockdevices":[{"name":"a","fstype":"btrfs"}]}'
    assert by_rule(snapshot(disks=plain))["sec.disk_encryption"].severity == "medium"


def test_secure_boot_off_is_explained_without_alarm():
    finding = by_rule(snapshot(secure_boot="SecureBoot disabled\n"))["sec.secure_boot"]
    assert finding.severity == "low" and "not urgent" in finding.detail


def test_screen_lock_off_is_noticed():
    snap = snapshot()
    snap["screen_lock"] = "[Daemon]\nAutolock=false\n"
    assert "sec.screen_lock" in by_rule(snap)


def test_a_waiting_kernel_is_noticed():
    assert "updates.reboot_kernel" in by_rule(snapshot(kernels="kernel-7.1.0 Tue\n"))
    assert "updates.reboot_kernel" not in by_rule(snapshot())


def test_memory_says_what_is_free_and_what_is_biggest():
    finding = by_rule(snapshot())["health.memory"]
    assert finding.title.startswith("7.6 GB of memory is free")
    assert "firefox 2.0 GB" in finding.detail and finding.severity == "info"


def test_low_memory_needs_attention():
    snap = snapshot()
    snap["files"]["meminfo"] = "MemTotal: 16000000 kB\nMemAvailable: 500000 kB\n"
    assert by_rule(snap)["health.memory"].severity == "high"


def test_a_limit_on_one_program_is_not_called_running_out():
    log = "Memory cgroup out of memory: Killed process 5 (python3)\n"
    rule = by_rule(snapshot(oom=log))
    assert rule["health.oom_limited"].severity == "info"
    assert "isn't your machine running out" in rule["health.oom_limited"].detail
    assert "health.oom_system" not in rule


def test_really_running_out_is_serious():
    log = "Out of memory: Killed process 5 (firefox)\n"
    assert by_rule(snapshot(oom=log))["health.oom_system"].severity == "high"


def test_pressure_is_a_bottleneck_only_when_high():
    assert "health.cpu_pressure" not in by_rule(snapshot())
    snap = snapshot()
    snap["files"]["pressure_cpu"] = "some avg10=0 avg60=70.00 avg300=0 total=1\n"
    assert by_rule(snap)["health.cpu_pressure"].severity == "medium"


def test_power_saver_is_only_mentioned_when_the_cpu_is_busy():
    assert "health.power_saver" not in by_rule(snapshot(power="power-saver\n"))
    snap = snapshot(power="power-saver\n")
    snap["files"]["pressure_cpu"] = "some avg10=0 avg60=15.00 avg300=0 total=1\n"
    assert "health.power_saver" in by_rule(snap)


def test_a_full_disk_is_noticed():
    assert by_rule(snapshot(df="M U\n/ 98%\n"))["health.disk_full"].severity == "high"
    assert "health.disk_full" not in by_rule(snapshot(df="M U\n/ 70%\n"))


def test_failed_services_are_listed_but_a_strange_name_gets_no_command():
    units = '[{"unit":"$(rm).service"}]'
    finding = by_rule(snapshot(failed_system=units))["health.failed_system"]
    assert finding.actions == () and finding.contains_external_text
    good = '[{"unit":"x.service"}]'
    [action] = by_rule(snapshot(failed_user=good))["health.failed_user"].actions
    assert action.argv == ("systemctl", "--user", "status", "x.service") and action.safe_to_run


@pytest.mark.parametrize("name", sorted(collect.COMMANDS))
def test_any_one_source_failing_never_crashes_or_invents_a_result(name):
    assert rules.CHECKERS
    for reason in ("missing_program", "timeout", "failed"):
        report = found(fail(snapshot(), name, reason))
        assert report.findings


def test_nothing_read_at_all_gives_no_false_comfort():
    snap = snapshot()
    for name in collect.COMMANDS:
        fail(snap, name)
    report = found(snap)
    titles = [f.title for f in report.findings]
    assert report.status == "partial"
    assert not any("firewall is on" in title or "SSH server is off" in title for title in titles)
    assert not any("encrypted" in title for title in titles)


def test_every_finding_explains_itself_and_every_command_declares_its_effect():
    for snap in (snapshot(), with_root(), snapshot(wifi="*:\n", ssh_active="inactive\n")):
        for finding in found(snap).findings:
            assert finding.title and finding.detail and finding.confidence_basis
            for action in finding.actions:
                assert action.effect in ("read_only", "user_change", "system_change", "destructive")
                if action.needs_root:
                    assert not action.safe_to_run


def test_the_same_problem_keeps_its_id():
    first = by_rule(snapshot())["ssh.reachable"].id
    assert by_rule(snapshot(who="x\n"))["ssh.reachable"].id == first


def test_identical_snapshots_give_identical_bytes_under_any_hash_seed(tmp_path):
    file = tmp_path / "s.json"
    file.write_text(json.dumps(snapshot()))
    outputs = set()
    for seed in ("1", "2"):
        code = (
            "import sys; from athena.cli import app; "
            "sys.argv = ['athena', 'overview', '--json', '--stable', "
            f"'--from-snapshot', {str(file)!r}]; app()"
        )
        done = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            env={**os.environ, "PYTHONHASHSEED": seed},
            check=True,
        )
        outputs.add(done.stdout)
    assert len(outputs) == 1 and NOW.encode() not in outputs.pop()


def test_bad_snapshots_are_refused(tmp_path):
    file = tmp_path / "s.json"
    file.write_text('{"schema": "nope"}')
    result = runner.invoke(
        build_app(discover()), ["overview", "--json", "--from-snapshot", str(file)]
    )
    assert result.exit_code == 1 and json.loads(result.stdout)["status"] == "error"


def test_text_from_the_system_is_shown_safely(tmp_path):
    snap = snapshot(connections="[red]\x1b[31mevil:802-11-wireless:w:activated\n")
    file = tmp_path / "s.json"
    file.write_text(json.dumps(snap))
    result = runner.invoke(
        build_app(discover()), ["overview", "--details", "--from-snapshot", str(file)]
    )
    assert result.exit_code == 0 and "\x1b" not in result.stdout and "[red]" in result.stdout


def test_a_section_can_be_asked_for_alone(tmp_path):
    file = tmp_path / "s.json"
    file.write_text(json.dumps(snapshot()))
    result = runner.invoke(
        build_app(discover()), ["overview", "ssh", "--json", "--from-snapshot", str(file)]
    )
    data = json.loads(result.stdout)
    assert {f["rule"].split(".")[0] for f in data["findings"]} == {"ssh"}


def test_only_you_add_trusted_networks():
    app = build_app(discover())
    assert runner.invoke(app, ["overview", "trust", "add", "Home"]).exit_code == 0
    assert collect.trusted_networks() == ["Home"]
    assert runner.invoke(app, ["overview", "trust", "remove", "Home"]).exit_code == 0
    assert collect.trusted_networks() == []


def test_the_network_is_never_scanned_and_nothing_can_prompt():
    assert ("nmcli", "-t", "-f", "IN-USE,SECURITY", "device", "wifi", "list", "--rescan", "no") in (
        probe.ALLOWED
    )
    assert ("sudo", "-n", "-l") in probe.ALLOWED
    for argv in probe.ALLOWED:
        if argv[0] == "sudo":
            assert "-n" in argv
        if argv[0] == "nmcli" and "wifi" in argv:
            assert argv[-2:] == ("--rescan", "no")


def test_every_command_the_overview_uses_is_on_the_list():
    assert set(collect.COMMANDS.values()) <= probe.ALLOWED


def test_nothing_on_the_lists_can_change_the_machine():
    verbs = {"disable", "enable", "start", "stop", "restart", "down", "up", "set", "remove"}
    verbs |= {"install", "rm", "off", "on", "kill", "reboot", "add", "delete"}
    for argv in probe.ALLOWED | probe.ROOT_ALLOWED:
        assert not verbs & set(argv), argv


@pytest.mark.parametrize(
    "bad",
    [
        ("sudo", "-l", "-U", "x; rm -rf /"),
        ("sudo", "-l", "-U", "$(id)"),
        ("sudo", "-l", "-U", "-h"),
        ("sudo", "reboot"),
        ("sshd", "-D"),
    ],
)
def test_root_commands_are_only_the_fixed_list(bad):
    with pytest.raises(probe.NotAllowed):
        probe.run_as_root(bad)


def test_keys_are_identified_without_keeping_the_key(tmp_path):
    blob = "AAAAC3NzaC1lZDI1NTE5AAAAIJdpdGVzdGtleWJsb2JmaWxsZXJmaWxsZXJmaWxsZXI="
    file = tmp_path / "authorized_keys"
    file.write_text(
        f"# a comment\nssh-ed25519 {blob} me@laptop\n"
        f'command="/bin/backup",no-pty ssh-rsa {blob} backup\n\nnot a key\n'
    )
    keys = collect.read_keys(file)
    assert [key["comment"] for key in keys] == ["me@laptop", "backup"]
    assert keys[1]["options"] == 'command="/bin/backup",no-pty'
    assert keys[0]["fingerprint"].startswith("SHA256:")
    assert blob not in json.dumps(keys)


def test_a_key_file_that_is_a_link_or_missing_is_not_followed(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("ssh-ed25519 AAAA hidden\n")
    link = tmp_path / "authorized_keys"
    link.symlink_to(secret)
    assert collect.read_keys(link) is None
    assert collect.read_keys(tmp_path / "nothing") is None


def test_empty_passwords_are_found_without_keeping_hashes(tmp_path):
    shadow = tmp_path / "shadow"
    shadow.write_text("root:$6$PLANTEDHASH:1::::::\nguest::1::::::\nlocked:!:1::::::\n")
    found_names = root_collect.empty_password_accounts(shadow)
    assert found_names == ["guest"]
    assert "PLANTEDHASH" not in json.dumps(found_names)


def account():
    return pwd.getpwuid(os.getuid())


def test_collecting_refuses_without_root(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(root_collect.CollectError, match="sudo"):
        root_collect.run()
    result = runner.invoke(build_app(discover()), ["collect"])
    assert result.exit_code == 1


def fake_root(monkeypatch, tmp_path):
    """Pretend to be root, without being it, so saving can be tested."""
    me = account()
    home = tmp_path / "person"
    home.mkdir()
    person = pwd.struct_passwd((me.pw_name, "x", me.pw_uid, me.pw_gid, "", str(home), me.pw_shell))
    monkeypatch.setattr(os, "seteuid", lambda _uid: None)
    monkeypatch.setattr(os, "setegid", lambda _gid: None)
    return person, home


def test_saving_is_private_and_owned_by_you(monkeypatch, tmp_path):
    person, home = fake_root(monkeypatch, tmp_path)
    file = root_collect.save({"schema": collect.ROOT_SCHEMA}, person)
    assert file == home / ".local/share/athena/collected/root.json"
    assert file.stat().st_mode & 0o777 == 0o600 and file.stat().st_uid == os.getuid()


def test_saving_replaces_a_planted_link_instead_of_following_it(monkeypatch, tmp_path):
    person, home = fake_root(monkeypatch, tmp_path)
    target = tmp_path / "target"
    target.write_text("safe")
    folder = home / ".local/share/athena/collected"
    folder.mkdir(parents=True)
    (folder / "root.json").symlink_to(target)
    file = root_collect.save({"schema": collect.ROOT_SCHEMA}, person)
    assert target.read_text() == "safe" and not file.is_symlink()


def test_collected_data_is_only_trusted_if_private_and_yours():
    file = collect.collected_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps({"schema": collect.ROOT_SCHEMA}))
    file.chmod(0o644)
    assert collect.read_collected() is None
    file.chmod(0o600)
    assert collect.read_collected() == {"schema": collect.ROOT_SCHEMA}
    file.write_text('{"schema": "other"}')
    assert collect.read_collected() is None


def test_collected_data_that_is_a_link_is_ignored(tmp_path):
    target = tmp_path / "t"
    target.write_text(json.dumps({"schema": collect.ROOT_SCHEMA}))
    target.chmod(0o600)
    file = collect.collected_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.symlink_to(target)
    assert collect.read_collected() is None


def test_forgetting_deletes_it():
    file = collect.collected_file()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("{}")
    result = runner.invoke(build_app(discover()), ["collect", "--forget"])
    assert result.exit_code == 0 and not Path(file).exists()


async def test_the_page_shows_the_overview_without_freezing(monkeypatch):
    from textual.widgets import Static

    from athena.core.registry import Discovery
    from athena.tools.overview import TOOL
    from athena.tui.app import AthenaApp

    monkeypatch.setattr(collect, "collect", snapshot)
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(120, 40)) as pilot:
        app.query_one("#overview-output", Static)
        for _ in range(40):
            await pilot.pause(0.1)
            shown = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
            if "SSH server" in shown:
                break
        # What couldn't be checked is said in words, never as an internal id.
        assert "SSH server" in shown and "Not checked, because it needs root" in shown


def test_a_radio_with_no_service_is_described_plainly():
    snap = fail(snapshot(bt_service="inactive\n"), "bluetooth", "failed")
    assert "bt.no_service" in by_rule(snap)


def test_only_measured_problems_are_suggested():
    rule = by_rule(
        snapshot(journal_size="Archived and active journals take up 1.8G in the file system.")
    )
    assert rule["improve.journal_large"].title.startswith("System logs are taking up 1.8 GB")
    [action] = rule["improve.journal_large"].actions
    assert action.needs_root and not action.safe_to_run
    small = "Archived and active journals take up 300.0M in the file system."
    assert "improve.journal_large" not in by_rule(snapshot(journal_size=small))


def test_trimming_is_only_mentioned_for_ssds_with_it_off():
    ssd = "nvme0n1 0 disk\nzram0 0 disk\n"
    assert "improve.trim_off" in by_rule(snapshot(disk_kinds=ssd, fstrim="disabled\n"))
    assert "improve.trim_off" not in by_rule(snapshot(disk_kinds=ssd, fstrim="enabled\n"))
    assert "improve.trim_off" not in by_rule(
        snapshot(disk_kinds="sda 1 disk\n", fstrim="disabled\n")
    )
    assert "improve.trim_off" not in by_rule(
        snapshot(disk_kinds="zram0 0 disk\n", fstrim="disabled\n")
    )


def test_many_kernels_are_noted():
    kernels = "".join(f"kernel-7.0.{n} Mon\n" for n in range(5))
    assert by_rule(snapshot(kernels=kernels))["improve.old_kernels"].severity == "info"


# ---- How the overview looks to a person


def made(*findings, checks=()):
    from athena.contract import Report

    return Report("overview", "all", "ok", {}, (), tuple(checks), tuple(findings))


def finding(rule, severity, title, detail="What it means, and what to try."):
    from athena.contract import Finding

    return Finding(rule, title, "system", severity, "certain", "Read.", title, detail)


def layout(report, **options):
    from athena.domains.system.overview.render import text

    return text(report, **options)


def test_the_summary_counts_what_needs_doing():
    from athena.contract import Check

    report = made(
        finding("ssh.a", "high", "Very bad"),
        finding("ssh.b", "medium", "Bad"),
        finding("sec.c", "medium", "Also bad"),
        finding("sec.d", "low", "Worth knowing"),
        finding("sec.e", "info", "Fine one"),
        finding("sec.f", "info", "Fine two"),
        finding("bt.on", "info", "Bluetooth isn't switched off"),
        checks=[
            Check("bluetooth.devices", "failed", "timeout"),
            Check("ssh.settings", "skipped", "needs_root"),
        ],
    )
    first = layout(report, width=120).splitlines()[0]
    assert first == (
        "This machine: 3 things to fix (1 urgent), 1 worth knowing, 2 fine, 2 couldn't check."
    )


def test_within_a_section_the_worst_comes_first_and_fine_comes_last():
    from athena.contract import Check

    report = made(
        finding("ssh.fine", "info", "All good here"),
        finding("ssh.low", "low", "Small thing"),
        finding("ssh.high", "high", "Big thing"),
        finding("ssh.medium", "medium", "Middle thing"),
        checks=[Check("ssh.settings", "skipped", "needs_root")],
    )
    rows = [
        line for line in layout(report).splitlines() if line.startswith("  ") and line[2] != " "
    ]
    assert [row.split()[0] for row in rows] == ["URGENT", "FIX", "NOTE", "UNKNOWN", "OK"]
    assert "Big thing" in rows[0] and "All good here" in rows[-1]


def test_details_wrap_under_their_title_at_80_columns():
    long = "This sentence is long enough to wrap more than once at eighty columns. " * 4
    printed = layout(made(finding("sec.x", "medium", "Something to fix", long)), width=80)
    lines = printed.splitlines()
    assert all(len(line) <= 80 and line == line.rstrip() for line in lines)
    start = next(n for n, line in enumerate(lines) if "Something to fix" in line)
    body = lines[start + 1 : start + 6]
    # Every line of the explanation starts in the same column as the title, after the status word.
    column = lines[start].index("Something")
    assert column == 11 and len(body) == 5
    assert all(line[:column].isspace() and not line[column].isspace() for line in body)
    assert " ".join(line.strip() for line in body) == long.strip()


def test_piped_and_no_color_output_is_plain_ascii_and_keeps_its_words(tmp_path):
    from io import StringIO

    from rich.console import Console

    from athena.domains.system.overview.render import renderables

    file = tmp_path / "s.json"
    file.write_text(json.dumps(snapshot()))
    result = runner.invoke(build_app(discover()), ["overview", "--from-snapshot", str(file)])
    assert result.exit_code == 0 and "\x1b" not in result.stdout
    assert result.stdout.isascii(), "piped output must be plain ASCII"
    assert "== SSH " in result.stdout and "FIX      The SSH server is running" in result.stdout
    report = found(snapshot())
    out = StringIO()
    console = Console(file=out, force_terminal=True, no_color=True, width=80)
    for part in renderables(report):
        console.print(part)
    assert out.getvalue().isascii() and "FIX" in out.getvalue()
    out = StringIO()
    console = Console(file=out, force_terminal=True, color_system="standard", width=80)
    for part in renderables(report):
        console.print(part)
    assert "\x1b[" in out.getvalue() and "──" in out.getvalue(), "a colour terminal gets colour"


def test_what_could_not_be_checked_is_plain_english_and_joins_its_finding():
    printed = layout(found(fail(snapshot(), "bluetooth", "timeout"), ("bluetooth",)))
    assert "bluetooth.devices" not in printed and "Not checked:" not in printed
    lines = printed.splitlines()
    title = next(n for n, line in enumerate(lines) if "Bluetooth isn't switched off" in line)
    assert lines[title].split()[0] == "UNKNOWN", "a finding Athena couldn't finish is never OK"
    rest = " ".join(lines[title : title + 6])
    assert "Couldn't check what's connected over Bluetooth, because it took too long." in " ".join(
        rest.split()
    )
    assert "1 couldn't check" in lines[0] and "fine" not in lines[0]


def test_a_check_athena_has_no_name_for_never_shows_its_id():
    from athena.contract import Check

    printed = layout(made(checks=[Check("health.new_thing", "failed", "made_up_reason")]))
    assert "new_thing" not in printed and "made_up_reason" not in printed
    assert "UNKNOWN  One of the checks in this section" in printed


def test_brief_shows_only_what_needs_attention_but_never_hides_what_was_not_checked(tmp_path):
    file = tmp_path / "s.json"
    file.write_text(json.dumps(snapshot()))
    result = runner.invoke(
        build_app(discover()), ["overview", "--brief", "--from-snapshot", str(file)]
    )
    printed = result.stdout
    assert result.exit_code == 0
    assert "FIX      The SSH server is running" in printed
    assert "UNKNOWN  How the SSH server is set up" in printed
    assert not any(line.startswith("  OK ") for line in printed.splitlines())
    assert "The firewall is on" not in printed
    assert "fine items aren't shown" in printed
    assert printed.splitlines()[0] == layout(found(snapshot())).splitlines()[0]


def test_the_json_is_the_same_whatever_the_layout(tmp_path):
    file = tmp_path / "s.json"
    file.write_text(json.dumps(snapshot()))
    app = build_app(discover())
    plain = runner.invoke(app, ["overview", "--json", "--stable", "--from-snapshot", str(file)])
    brief = runner.invoke(
        app, ["overview", "--json", "--stable", "--brief", "--from-snapshot", str(file)]
    )
    assert plain.exit_code == 0 and plain.stdout == brief.stdout
    assert json.loads(plain.stdout)["schema"] == "athena.report/1"


async def test_the_page_folds_away_what_is_fine(monkeypatch):
    from textual.widgets import Collapsible

    from athena.core.registry import Discovery
    from athena.tools.overview import TOOL
    from athena.tui.app import AthenaApp

    monkeypatch.setattr(collect, "collect", lambda: snapshot())
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(120, 50)) as pilot:
        for _ in range(50):
            await pilot.pause(0.1)
            if app.query(Collapsible):
                break
        shown = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
        assert "This machine:" in shown and "── SSH " in shown
        assert "FIX      The SSH server is running and reachable" in shown
        folds = list(app.query(Collapsible))
        assert folds and all(fold.collapsed for fold in folds)
        assert "The firewall is on" not in shown
