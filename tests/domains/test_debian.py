"""Debian 13 support, from a synthetic fixture and made-up cases."""

import json
import os
import sys
import time
from pathlib import Path

import pytest

from athena.core import distro
from athena.domains.system import boot, packages
from athena.domains.system.backends import apt
from athena.domains.system.overview import activity, collect, root_collect, rules
from athena.parts.linux import PART
from athena.safety import probe

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "debian13.json").read_text("utf-8"))
NOW = "2026-12-09T12:00:00+00:00"
HOST = {"os_id": "debian", "os_version": "13", "os_like": "", "arch": "x86_64"}


def probed(name):
    return {key: FIXTURE["probes"][name][key] for key in ("argv", "exit_code", "failure", "stdout")}


def source(stdout="", failure="", code=0):
    return {"argv": [], "exit_code": code, "failure": failure, "stdout": stdout}


# ---- The probe


def python(code, timeout=10):
    return probe._execute((sys.executable, "-c", code), timeout)


def test_the_search_path_reaches_sbin_without_repeats():
    parts = probe._ENVIRONMENT["PATH"].split(os.pathsep)
    assert {"/usr/sbin", "/sbin", "/usr/local/sbin"} <= set(parts)
    assert len(parts) == len(set(parts))
    assert probe._search_path("/opt/x:/usr/bin").startswith("/opt/x:/usr/bin:/usr/local/sbin")


def test_too_much_output_stops_the_program(monkeypatch):
    monkeypatch.setattr(probe, "MAX_OUTPUT_BYTES", 1000)
    started = time.monotonic()
    result = python("import sys\nwhile True: sys.stdout.write('x' * 4096)", timeout=30)
    assert (len(result.stdout), result.truncated, result.failure) == (1000, True, "")
    assert time.monotonic() - started < 10


def test_output_exactly_at_the_cap_is_whole(monkeypatch):
    monkeypatch.setattr(probe, "MAX_OUTPUT_BYTES", 5)
    result = python("print('abcd')")
    assert (result.stdout, result.truncated, result.exit_code) == ("abcd\n", False, 0)


def test_a_full_error_pipe_does_not_block():
    result = python("import sys; sys.stderr.write('e' * 1_000_000); print('done')")
    assert result.stdout == "done\n" and result.ok


@pytest.mark.parametrize(
    "message",
    ["Permission denied", "Operation not permitted (you must be root)", "Are you root?"],
)
def test_being_refused_is_told_apart_from_failing(message):
    result = python(f"import sys; sys.exit({message!r})")
    assert result.failure == "permission_denied" and result.exit_code == 1
    assert python("import sys; sys.exit('broken')").failure == "failed"


@pytest.mark.parametrize("closing", ["", "import os; os.close(1); os.close(2); "])
def test_a_slow_program_is_stopped(closing):
    started = time.monotonic()
    assert python(f"{closing}import time; time.sleep(30)", timeout=1).failure == "timeout"
    assert time.monotonic() - started < 10


# ---- Boot


def test_plain_blame_is_read_slowest_first():
    assert boot.parse_blame(probed("blame_text")["stdout"]) == [
        ("systemd-networkd-wait-online.service", 6.245),
        ("ssh.service", 1.102),
        ("systemd-journald.service", 0.412),
    ]
    assert boot.parse_blame("1h 1min 2.5s a.service\n 900us b.service\n") == [
        ("a.service", 3662.5),
        ("b.service", 0.001),
    ]


def test_blame_falls_back_to_plain_text(monkeypatch):
    seen = []

    def run(argv, timeout=None):
        seen.append(argv)
        failed = argv == boot.BLAME_COMMAND
        return probe.ProbeResult(argv, "", 1 if failed else 0, "failed" if failed else "")

    monkeypatch.setattr(probe, "run", run)
    data = boot.collect()
    assert data["sources"]["blame"]["argv"] == list(boot.BLAME_TEXT_COMMAND)
    assert boot.BLAME_TEXT_COMMAND in seen


# ---- Packages


def apt_snapshot(**changes):
    sources = {name: probed(name) for name in apt.COMMANDS}
    sources.update(changes)
    return {
        "schema": packages.SNAPSHOT_SCHEMA,
        "kind": "packages",
        "collected_at": NOW,
        "cache_updated": NOW,
        "host": dict(HOST),
        "sources": sources,
    }


def by_rule(report):
    return {finding.rule: finding for finding in report.findings}


def test_apt_updates_kept_back_and_unneeded():
    report = packages.report(apt_snapshot())
    found = by_rule(report)
    assert found["updates.security"].title == "1 security update waiting"
    assert "libssl3t64" in found["updates.security"].detail
    assert found["updates.available"].title == "3 updates are available"
    assert "demo-kernel-meta" in found["updates.kept_back"].detail
    assert "demo-unused" in found["packages.unneeded"].detail
    assert "packages.healthy" in found and report.status == "ok"
    for finding in report.findings:
        for action in finding.actions:
            assert action.needs_root and not action.safe_to_run


def test_ubuntu_security_origins_count():
    text = "Inst curl [1] (2 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n"
    assert apt.parse_installs(text) == {"curl": ("1", True)}


def test_broken_apt_and_dpkg():
    audit = source("The following packages are only half configured:\n libdemo  A demo\n")
    unmet = source(
        "The following packages have unmet dependencies:\n demo : Depends: x\n", "failed", 100
    )
    for snap in (apt_snapshot(dpkg_audit=audit), apt_snapshot(apt_check=unmet)):
        assert by_rule(packages.report(snap))["packages.broken"].severity == "high"
    other = packages.report(apt_snapshot(apt_check=source("Reading...", "failed", 100)))
    assert "packages.healthy" not in by_rule(other) and other.status == "partial"


def test_without_the_wider_simulation_no_all_clear_is_given():
    plain = source("Calculating upgrade...\n")
    report = packages.report(
        apt_snapshot(apt_upgrade=plain, apt_upgrade_new_pkgs=source("", "failed", 100))
    )
    assert "updates.no_security" not in by_rule(report)


def test_the_host_chooses_the_package_manager(monkeypatch):
    seen = []
    monkeypatch.setattr(probe, "run", lambda argv: seen.append(argv) or probe.ProbeResult(argv))
    names = packages.collect_sources(packages.FAST, {"os_id": "mint", "os_like": "ubuntu debian"})
    assert tuple(names) == apt.FAST and all(argv[0] == "apt-get" for argv in seen)
    missing = source("", "missing_program", None)
    report = packages.report(apt_snapshot(**dict.fromkeys(apt.COMMANDS, missing)))
    assert report.exit_code == 5 and "apt-get" in report.errors[0]


def test_cache_age_comes_from_release_files_and_never_pkgcache(tmp_path):
    lists = tmp_path / "lists"
    lists.mkdir()
    for name, stamp in (("a_InRelease", 1_000_000), ("b_Release", 2_000_000)):
        (lists / name).write_text("x")
        os.utime(lists / name, (stamp, stamp))
    (tmp_path / "pkgcache.bin").write_text("x")
    stamp_file = tmp_path / "update-success-stamp"
    assert apt.cache_updated(lists, stamp_file).startswith("1970-01-24")
    empty = tmp_path / "empty"
    empty.mkdir()
    assert apt.cache_updated(empty, stamp_file) == ""
    stamp_file.write_text("")
    os.utime(stamp_file, (86_400, 86_400))
    assert apt.cache_updated(empty, stamp_file).startswith("1970-01-02")


@pytest.mark.parametrize(
    "older,newer",
    [
        ("6.12.9-1", "6.12.10-1"),
        ("1.0~rc1-1", "1.0-1"),
        ("1.0-1", "1.0-1+deb13u1"),
        ("2.0", "1:1.0"),
        ("1.0a", "1.0+"),
        ("1.0-2", "1.0-10"),
    ],
)
def test_debian_versions_are_ordered(older, newer):
    assert apt.compare_versions(older, newer) == -1
    assert apt.compare_versions(newer, older) == 1
    assert apt.compare_versions(newer, newer) == 0


def test_only_installed_signed_versioned_kernels_are_listed():
    text = probed("dpkg_kernels")["stdout"] + "ii \tlinux-image-amd64\t6.12.10-1\n"
    assert [release for release, _ in apt.parse_kernels(text)] == ["6.12.10-amd64", "6.12.9-amd64"]


# ---- Overview


def overview(files=None, **sources):
    base = {name: source() for name in (*collect.COMMANDS, *collect.OPTIONAL_COMMANDS)}
    base.update(
        {name: source("", "missing_program", None) for name in ("firewall_state", "ufw", "rfkill")}
    )
    base.update(
        {k: v if isinstance(v, dict) else source(v) for k, v in sources.items()},
    )
    return {
        "schema": collect.SNAPSHOT_SCHEMA,
        "kind": "overview",
        "collected_at": NOW,
        "host": dict(HOST),
        "user": "sam",
        "sources": base,
        "files": files or {},
    }


def section(snap, name):
    found, checks = rules.CHECKERS[name](snap)
    return {f.rule: f for f in found}, {c.id: (c.status, c.reason) for c in checks}


@pytest.mark.parametrize(
    "sources,units",
    [
        ({"ssh_deb_active": "active\n", "ssh_active": "active\n"}, ("ssh",)),
        ({"ssh_enabled": "alias\n", "ssh_active": "active\n"}, ("ssh",)),
        ({"ssh_active": "active\n"}, ("sshd",)),
        ({"ssh_socket_active": "active\n"}, ("ssh.socket",)),
        (
            {"ssh_socket_active": "active\n", "ssh_deb_active": "active\n"},
            ("ssh.socket", "ssh"),
        ),
    ],
)
def test_ssh_is_stopped_by_its_real_unit(sources, units):
    snap = overview(nft_ruleset=probed("nft_nonroot"), **sources)
    finding = section(snap, "ssh")[0]["ssh.running"]
    [stop] = finding.actions
    assert stop.argv == ("sudo", "systemctl", "disable", "--now", *units)
    assert stop.undo == ("sudo", "systemctl", "enable", "--now", *units)
    assert "couldn't verify" in finding.detail and "doesn't list" not in finding.detail


def test_a_log_seen_under_both_names_is_counted_once():
    line = "Failed password for root from 203.0.113.5 port 5 ssh2"
    snap = overview(log_ssh=f"{line}\n{line}\n", log_ssh_deb=f"{line}\n{line}\n{line}\n")
    assert activity.ssh_log(snap).splitlines() == [line] * 3
    snap["sources"]["group"] = source("adm:x:4:sam\n")
    found, _ = activity.findings(snap)
    [failed] = [f for f in found if f.rule == "activity.ssh_failed"]
    assert failed.actions[0].argv == ("sudo", "apt", "install", "fail2ban")


def test_network_without_networkmanager():
    missing = source("", "missing_program", None)
    route = '[{"gateway":"192.0.2.1"}]'
    found, checks = section(
        overview({"wireless_ifaces": "wlan0"}, connections=missing, routes=route), "network"
    )
    assert checks["network.wifi"] == ("unsupported", "missing_program")
    assert "192.0.2.1" in found["net.current"].detail
    assert "couldn't check" in found["net.current"].detail
    _, checks = section(
        overview({"wireless_ifaces": ""}, connections=missing, routes=route), "network"
    )
    assert checks["network.wifi"][0] == "ran"


def test_radios_and_apparmor_come_from_sysfs():
    sysfs = FIXTURE["sysfs"]
    files = {
        "rfkill_sysfs": json.dumps(sysfs["rfkill"]),
        "apparmor_sysfs": sysfs["apparmor_enabled"],
    }
    snap = overview(files, apparmor=source("", "missing_program", None))
    assert "bt.on" in section(snap, "bluetooth")[0]
    assert section(snap, "security")[0]["sec.apparmor"].title == "AppArmor enabled: Yes"
    files["rfkill_sysfs"] = '[{"type":"bluetooth","soft":"1","hard":"0"}]'
    assert "bt.off" in section(overview(files), "bluetooth")[0]
    found, checks = section(overview({}), "bluetooth")
    assert not found and checks["bluetooth.state"][0] == "unsupported"


def test_a_refused_firewall_needs_root():
    snap = overview(nft_ruleset=probed("nft_nonroot"))
    assert section(snap, "security")[1]["security.firewall"] == ("skipped", "needs_root")


NFT = """table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        tcp dport 22 accept
    }
}
"""
NFT_FORWARD_ONLY = """table ip filter {
    chain INPUT {
        type filter hook input priority filter; policy accept;
    }
    chain FORWARD {
        type filter hook forward priority filter; policy drop;
    }
}
"""


def test_root_collected_firewall_rules_are_used():
    for key, text, state in (
        ("nft", NFT, "on"),
        ("nft", NFT_FORWARD_ONLY, "off"),
        ("ufw", "Status: active\n22/tcp  ALLOW IN  Anywhere\n", "on"),
    ):
        snap = overview(nft_ruleset=probed("nft_nonroot"))
        snap["root"] = {"schema": collect.ROOT_SCHEMA, "collected_at": NOW, key: text}
        finding = section(snap, "security")[0]["sec.firewall"]
        assert finding.title == f"The firewall is {state}"
        assert "athena collect" in finding.confidence_basis


def test_root_collect_keeps_only_firewalls_that_answered(monkeypatch):
    def run_as_root(argv, timeout=30):
        assert argv in probe.ROOT_ALLOWED or argv[:3] == ("sudo", "-l", "-U")
        ok = argv[0] == "nft"
        return probe.ProbeResult(argv, "", 0 if ok else 1, "" if ok else "failed")

    monkeypatch.setattr(probe, "run_as_root", run_as_root)
    monkeypatch.setattr(root_collect, "login_accounts", list)
    data = root_collect.gather()
    assert data["nft"] == "" and "ufw" not in data


def test_only_a_real_tailscale_address_is_tailnet_only():
    addresses = json.dumps(
        [
            {"ifname": "tailscale0", "addr_info": [{"local": "100.64.0.10"}]},
            {"ifname": "eth0", "addr_info": [{"local": "100.64.0.20"}]},
        ]
    )

    def ports(*listeners):
        rows = "".join(f"tcp LISTEN 0 1 {item} 0.0.0.0:*\n" for item in listeners)
        snap = overview(listening=rows, ip_addrs=addresses, ufw="Status: inactive\n")
        return section(snap, "ports")[0]["ports.listening"]

    only = ports("100.64.0.10:22")
    assert "tailnet: TCP 22" in only.detail and only.severity == "info"
    for listeners in (
        ("0.0.0.0:22",),
        ("[::]:22",),
        ("100.64.0.20:22",),
        ("100.64.0.10:22", "0.0.0.0:22"),
    ):
        finding = ports(*listeners)
        assert "tailnet" not in finding.detail and finding.severity == "medium"


V2 = "cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3"
V3 = V2 + " avx avx2 bmi1 bmi2 f16c fma abm movbe xsave"
V4 = V3 + " avx512f avx512bw avx512cd avx512dq avx512vl"


@pytest.mark.parametrize(
    "cpuinfo,level",
    [
        (FIXTURE["cpuinfo_head"], 1),
        (f"flags\t: {V2}\n", 2),
        (f"flags\t: {V3}\n", 3),
        (f"flags\t: {V4}\n", 4),
    ],
)
def test_the_processor_level(cpuinfo, level):
    found, checks = section(overview({"cpuinfo": cpuinfo}), "health")
    finding = found["sys.cpu.isa_level"]
    assert finding.title.endswith(f"x86-64-v{level}")
    assert finding.severity == ("low" if level == 1 else "info")
    assert checks["health.cpu_isa"][0] == "ran"


def test_other_processors_are_not_guessed_at():
    snap = overview({"cpuinfo": "Features: fp asimd\n"})
    snap["host"]["arch"] = "aarch64"
    assert "sys.cpu.isa_level" not in section(snap, "health")[0]


def test_debian_kernels_ask_for_a_restart():
    snap = overview(kernel=FIXTURE["uname_r"] + "\n", dpkg_kernels=probed("dpkg_kernels"))
    assert "6.12.10-amd64" in section(snap, "updates")[0]["updates.reboot_kernel"].detail
    many = "".join(f"ii \tlinux-image-6.1.{n}-amd64\t6.1.{n}-1\n" for n in range(5))
    finding = section(overview(dpkg_kernels=many), "improve")[0]["improve.old_kernels"]
    assert finding.confidence_basis == "Read from dpkg-query."


def test_optional_sources_may_be_left_out_but_not_mangled():
    snap = overview()
    for name in collect.OPTIONAL_COMMANDS:
        del snap["sources"][name]
    assert rules.report(collect.check_snapshot(snap))
    snap["sources"]["ip_addrs"] = "nope"
    with pytest.raises(collect.BadSnapshot):
        collect.check_snapshot(snap)


def test_new_commands_are_allowed_and_the_judge_is_provided():
    assert set(collect.OPTIONAL_COMMANDS.values()) <= probe.ALLOWED
    assert set(apt.COMMANDS.values()) <= probe.ALLOWED
    assert PART.provides["overview_judge"] == rules.__name__


# ---- Install hints


@pytest.mark.parametrize(
    "os_release,hint",
    [
        ("ID=fedora", "sudo dnf install bubblewrap"),
        ("ID=debian", "sudo apt install bubblewrap"),
        ("ID=arch", "sudo pacman -S bubblewrap"),
        ("ID=opensuse-tumbleweed", "sudo zypper install bubblewrap"),
        ("ID=plan9", "install bubblewrap with your package manager"),
    ],
)
def test_install_hints(os_release, hint):
    assert distro.install_hint("bubblewrap", distro.parse(os_release)) == hint
