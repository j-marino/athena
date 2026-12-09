"""Recon's hardware section (phase R1): the USB inventory, the odd-device rules, and how the
machine treats a new device.

`fixtures/sys` is the real recording: 4 root hubs and a built-in Bluetooth radio. The trees under
`fixtures/synthetic/` are made up, since no real device was plugged in to record them. Each holds
one case: a BadUSB-style stick that can type, a security key, a phone tethering, and a hub with a
stick, a blocked device and a mouse that calls itself a drive behind it.
"""

import json
import shutil
from pathlib import Path

import pytest

from athena.domains.recon import hardware, report, section, usb_ids, usb_rules, usb_sysfs
from athena.safety import probe
from athena.safety.probe import ProbeResult

SYNTHETIC = Path(__file__).parent / "fixtures" / "synthetic"
IDS = (SYNTHETIC / "usb.ids",)
CLAIMS = ("recon.usb.storage_and_keyboard", "recon.usb.name_says_drive", "recon.usb.adds_network")
RECORDED = {
    hardware.USBGUARD_ACTIVE: "usbguard-active.txt",
    hardware.USBGUARD_ENABLED: "usbguard-enabled.txt",
    hardware.BOLTCTL: "boltctl-list.txt",
    hardware.JOURNAL: "journal-usb.txt",
    hardware.ROUTES: "ip-route-default.json",
    **{argv: f"gsettings-{key}.txt" for key, argv in hardware.GSETTINGS.items()},
}


@pytest.fixture(autouse=True)
def fresh():
    hardware.forget_cache()
    yield
    hardware.forget_cache()


@pytest.fixture
def probes(monkeypatch, recon_fixtures):
    """Every probe answers from the recordings, unless a test overrides one by argv."""
    overrides: dict[tuple[str, ...], ProbeResult] = {}
    calls: list[tuple[str, ...]] = []

    def run(argv, timeout=None):
        calls.append(argv)
        if argv in overrides:
            return overrides[argv]
        if argv not in RECORDED:
            # Other sections' commands, like the radio's on the page. They fail, as if missing.
            return ProbeResult(argv, "", None, "failed")
        name = RECORDED[argv]
        code = int((recon_fixtures / "commands" / f"{name}.exit").read_text())
        text = (recon_fixtures / "commands" / name).read_text()
        return ProbeResult(argv, text, code, "" if code == 0 else "failed")

    monkeypatch.setattr(probe, "run", run)
    run.overrides = overrides
    run.calls = calls
    return run


@pytest.fixture
def machine(tmp_path, monkeypatch, recon_fixtures, probes):
    """Reads one sysfs tree, with this laptop's input list and a KDE config folder."""
    proc = tmp_path / "proc" / "bus" / "input"
    proc.mkdir(parents=True)
    shutil.copy(recon_fixtures / "files" / "proc-bus-input-devices.txt", proc / "devices")
    config = tmp_path / "config"
    config.mkdir()
    (config / "kded5rc").write_text("[Module-device_automounter]\nautoload=false\n")
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "KDE")

    def read(sys_root: Path, ids=IDS) -> dict:
        hardware.forget_cache()
        return hardware.collect(sys_root, ids, tmp_path / "proc", config)

    read.config = config
    return read


def rules(findings) -> list[str]:
    return sorted(finding.rule for finding in findings)


def checks_by_name(checks) -> dict[str, str]:
    return {check.id.removeprefix("recon.hardware."): check.status for check in checks}


def case(name: str) -> Path:
    return SYNTHETIC / name / "sys"


def test_this_laptop_has_one_built_in_bluetooth_radio_and_nothing_odd(machine, sys_root):
    findings, checks = hardware.judge(machine(sys_root, usb_ids.PATHS))
    assert rules(findings) == [
        "recon.usb.attached",
        "recon.usb.guard_off",
        "recon.usb.trust_on_plug",
    ]
    attached = next(f for f in findings if f.rule == "recon.usb.attached")
    assert attached.title == "1 USB device: 1 built in, 0 plugged in"
    assert "3-4" in attached.detail and "8087:0029" in attached.detail
    assert "Bluetooth radio" in attached.detail and "btusb" in attached.detail
    assert "hci0" in attached.detail and "14 input devices" in attached.detail
    assert "The kernel saw 1 USB device connect this boot." in attached.detail
    assert all(status == "ran" for status in checks_by_name(checks).values()), checks
    assert section.state(checks) == section.CHECKED
    assert hardware.card(findings, checks) == [
        "1 USB device: 1 built in, 0 plugged in",
        "Nothing odd found",
        "USBGuard off, new devices trusted",
    ]


def test_names_come_from_usb_ids_when_the_system_has_it(machine, sys_root):
    if usb_ids.find() is None:
        pytest.skip("no usb.ids on this machine")
    data = machine(sys_root, usb_ids.PATHS)
    device = data["usb"]["devices"][0]
    assert device["vendor_name"] == "Intel Corp." and "Bluetooth" in device["product_name"]


def test_a_drive_that_can_type_is_flagged_but_only_as_possible(machine):
    findings, checks = hardware.judge(machine(case("badusb")))
    odd = next(f for f in findings if f.rule == "recon.usb.storage_and_keyboard")
    assert odd.severity == "high" and odd.confidence == "possible"
    assert "storage part and a keyboard part" in odd.detail and "sdb" in odd.detail
    assert odd.evidence[0].text == "08:06:50 03:01:01"
    assert ("athena", "recon", "usb", "found") in [action.argv for action in odd.actions]
    assert hardware.card(findings, checks)[1] == "A drive that can also type"


def test_a_security_key_is_named_and_never_trips_the_storage_and_keyboard_rule(machine):
    data = machine(case("security-key"))
    findings, _checks = hardware.judge(data)
    assert not set(rules(findings)) & set(CLAIMS)
    device = data["usb"]["devices"][0]
    assert usb_rules.kind(device).startswith("security key")
    fido = [part for part in device["interfaces"] if part.get("hid", {}).get("fido")]
    assert len(fido) == 1


def test_a_phone_tethering_added_a_network_card(machine, probes):
    findings, checks = hardware.judge(machine(case("phone-tethering")))
    network = next(f for f in findings if f.rule == "recon.usb.adds_network")
    assert network.severity == "medium" and network.confidence == "possible"
    assert "usb0" in network.detail and "rndis_host" in network.detail
    assert ("ip", "address", "show", "dev", "usb0") in [action.argv for action in network.actions]
    assert checks_by_name(checks)["default_route"] == "ran"


def test_a_network_card_that_carries_the_default_route_is_high(machine, probes):
    route = '[{"dst":"default","gateway":"192.168.42.129","dev":"usb0"}]'
    probes.overrides[hardware.ROUTES] = ProbeResult(hardware.ROUTES, route, 0)
    findings, _ = hardware.judge(machine(case("phone-tethering")))
    network = next(f for f in findings if f.rule == "recon.usb.adds_network")
    assert network.severity == "high" and "default route goes through usb0" in network.detail


def test_unreadable_routes_are_said_not_guessed(machine, probes):
    probes.overrides[hardware.ROUTES] = ProbeResult(hardware.ROUTES, failure="missing_program")
    findings, checks = hardware.judge(machine(case("phone-tethering")))
    network = next(f for f in findings if f.rule == "recon.usb.adds_network")
    assert network.severity == "medium" and "couldn't read your routes" in network.detail
    assert checks_by_name(checks)["default_route"] == "failed"


def test_behind_a_hub_blocked_and_misnamed_devices(machine):
    data = machine(case("hub"))
    devices = {device["name"]: device for device in data["usb"]["devices"]}
    assert devices["1-4"]["hub"] and devices["1-4.1"]["parent"] == "1-4"
    blocked = devices["1-4.2"]
    assert blocked["authorized"] is False and blocked["interfaces_from"] == "descriptors"
    assert usb_rules.claims(blocked) == "08:06:50 03:01:01"
    findings, checks = hardware.judge(data)
    by_rule = {}
    for finding in findings:
        by_rule.setdefault(finding.rule, []).append(finding)
    # The blocked one can't type yet, so it's low, and it says why.
    (typing,) = by_rule["recon.usb.storage_and_keyboard"]
    assert typing.severity == "low" and "blocked" in typing.detail
    (misnamed,) = by_rule["recon.usb.name_says_drive"]
    assert "1-4.3" in misnamed.detail and "a mouse" in misnamed.detail
    assert sorted(f.subject for f in by_rule["recon.usb.unknown_ids"]) == [
        "usb:1-4.2:1234:5678",
        "usb:1-4.3:1209:beef",
    ]
    # authorized_default is 0 here, so nothing is trusted at plug-in.
    assert "recon.usb.trust_on_plug" not in by_rule
    assert checks_by_name(checks)["usb_interfaces"] == "ran"
    assert "Cruzer Blade" in by_rule["recon.usb.attached"][0].detail


@pytest.mark.parametrize("name", ["badusb", "security-key", "phone-tethering", "hub"])
def test_every_finding_says_what_it_saw_means_and_what_to_do(machine, name):
    findings, _ = hardware.judge(machine(case(name)))
    for finding in findings:
        assert finding.detail.startswith("Saw: ") and "\nMeans: " in finding.detail
        assert "\nDo: " in finding.detail and finding.actions, finding.rule
        assert finding.rule.startswith(("recon.usb.", "recon.hw."))
        if finding.rule in CLAIMS:
            assert finding.confidence == "possible"


def test_the_snapshot_keeps_no_serial_numbers(machine):
    for name in ("badusb", "phone-tethering", "hub"):
        text = json.dumps(machine(case(name)))
        assert "SYNTHETIC" not in text and '"has_serial": true' in text


def test_the_same_snapshot_gives_the_same_report(machine):
    data = machine(case("hub"))
    snapshot = {"schema": report.SNAPSHOT_SCHEMA, "host": {}, "sections": {"hardware": data}}
    again = json.loads(json.dumps(snapshot))
    assert report.build(snapshot).to_json(True) == report.build(again).to_json(True)


def test_device_chosen_text_is_cleaned_and_never_in_a_command(machine, tmp_path):
    tree = tmp_path / "sys"
    shutil.copytree(case("badusb"), tree, symlinks=True)
    device = tree / "devices" / "pci0000:00" / "0000:00:14.0" / "usb1" / "1-1"
    (device / "product").write_text("[bold]Flash Drive\x1b[31m‮\n")
    findings, _ = hardware.judge(machine(tree, (tmp_path / "no.ids",)))
    texts = " ".join(f.detail for f in findings)
    assert "[bold]Flash Drive[31m" in texts and "\x1b" not in texts and "‮" not in texts
    for finding in findings:
        for action in finding.actions:
            assert not any("bold" in part or "Flash" in part for part in action.argv)


def test_without_sysfs_nothing_is_claimed(machine, tmp_path):
    findings, checks = hardware.judge(machine(tmp_path / "missing"))
    assert findings == [] and checks_by_name(checks) == {"usb_devices": "failed"}
    assert hardware.card(findings, checks)[0] == "Couldn't read USB devices"
    assert section.state(checks) == section.NOT_CHECKED


def test_an_old_or_empty_snapshot_is_judged_as_not_read():
    findings, checks = hardware.judge({"built": False})
    assert findings == [] and checks[0].status == "failed"


def test_without_usb_ids_devices_are_unnamed_and_it_says_so(machine, sys_root, tmp_path):
    findings, checks = hardware.judge(machine(sys_root, (tmp_path / "none.ids",)))
    assert checks_by_name(checks)["usb_names"] == "skipped"
    assert "recon.usb.unknown_ids" not in rules(findings)
    assert section.state(checks) == section.PARTLY


def test_missing_programs_are_skipped_never_fine(machine, sys_root, probes):
    for argv in RECORDED:
        probes.overrides[argv] = ProbeResult(argv, failure="missing_program")
    findings, checks = hardware.judge(machine(sys_root))
    status = checks_by_name(checks)
    assert status["usbguard"] == "skipped" and status["plug_events"] == "skipped"
    assert "recon.usb.guard_off" not in rules(findings)
    assert hardware.card(findings, checks)[2] == "USBGuard: couldn't check"


def test_usbguard_on_says_its_rules_need_root(machine, sys_root, probes):
    active, enabled = hardware.USBGUARD_ACTIVE, hardware.USBGUARD_ENABLED
    probes.overrides[active] = ProbeResult(active, "active\n", 0)
    probes.overrides[enabled] = ProbeResult(enabled, "enabled\n", 0)
    findings, checks = hardware.judge(machine(sys_root))
    assert "recon.usb.guard_off" not in rules(findings)
    assert checks_by_name(checks)["usbguard_rules"] == "skipped"
    assert hardware.card(findings, checks)[2] == "USBGuard on"


def test_the_usbguard_steps_are_copy_only_and_say_how_to_undo(machine, sys_root):
    findings, _ = hardware.judge(machine(sys_root))
    guard = next(f for f in findings if f.rule == "recon.usb.guard_off")
    assert not any(action.safe_to_run for action in guard.actions if action.needs_root)
    assert "reject with-interface all-of { 08:*:* 03:01:* }" in guard.detail
    assert "blocks every device" in guard.detail and "disable --now usbguard" in guard.detail
    start = next(action for action in guard.actions if action.id == "start")
    assert start.undo == ("sudo", "systemctl", "disable", "--now", "usbguard")


def test_kde_automount_unknown_is_unsupported(machine, sys_root):
    (machine.config / "kded5rc").unlink()
    findings, checks = hardware.judge(machine(sys_root))
    assert checks_by_name(checks)["automount"] == "unsupported"
    assert "recon.usb.automount_on" not in rules(findings)


def test_kde_automount_on_is_low(machine, sys_root):
    (machine.config / "kded5rc").write_text("[Module-device_automounter]\nautoload=true\n")
    (machine.config / "kded_device_automounterrc").write_text(
        "[General]\nAutomountEnabled=true\nAutomountOnPlugin=true\n"
    )
    findings, _ = hardware.judge(machine(sys_root))
    automount = next(f for f in findings if f.rule == "recon.usb.automount_on")
    assert automount.severity == "low"


def test_gnome_settings_are_only_read_on_gnome(machine, sys_root, probes, monkeypatch):
    machine(sys_root)
    assert not any(argv[0] == "gsettings" for argv in probes.calls)
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "ubuntu:GNOME")
    probes.overrides[hardware.GSETTINGS["autorun-never"]] = ProbeResult((), "false\n", 0)
    findings, checks = hardware.judge(machine(sys_root))
    assert {"recon.usb.automount_on", "recon.usb.autorun_prompt"} <= set(rules(findings))
    assert checks_by_name(checks)["autorun"] == "ran"


def test_an_unknown_desktop_is_unsupported(machine, sys_root, monkeypatch):
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "Hyprland")
    _, checks = hardware.judge(machine(sys_root))
    assert checks_by_name(checks)["automount"] == "unsupported"


BOLT = """\
 ● Example Dock
   ├─ type:          peripheral
   ├─ uuid:          00000000-0000-0000-ffff-ffffffffffff
   ├─ status:        connected
   └─ authflags:     none
"""


def test_thunderbolt_without_an_iommu_and_a_device_waiting(machine, probes, tmp_path):
    tree = tmp_path / "sys"
    shutil.copytree(case("badusb"), tree, symlinks=True)
    shutil.rmtree(tree / "class" / "iommu")
    (tree / "bus" / "thunderbolt" / "devices" / "domain0").mkdir(parents=True)
    probes.overrides[hardware.BOLTCTL] = ProbeResult(hardware.BOLTCTL, BOLT, 0)
    findings, checks = hardware.judge(machine(tree))
    iommu = next(f for f in findings if f.rule == "recon.hw.iommu_off")
    assert iommu.severity == "medium"
    waiting = next(f for f in findings if f.rule == "recon.hw.thunderbolt_unauthorised")
    uuid = "00000000-0000-0000-ffff-ffffffffffff"
    assert ("boltctl", "authorize", uuid) in [action.argv for action in waiting.actions]
    assert "Example Dock" not in waiting.detail
    assert checks_by_name(checks)["thunderbolt"] == "ran"


def test_a_bad_thunderbolt_uuid_never_reaches_a_command():
    devices = hardware.bolt_devices(BOLT.replace("00000000-", "$(reboot)-"))
    assert devices[0]["status"] == "connected"
    data = {"thunderbolt": {"domains": ["domain0"]}, "iommu": {"units": ["dmar0"]}}
    source = {"failure": "", "exit_code": 0, "stdout": BOLT.replace("00000000-", "$(reboot)-")}
    findings, _ = hardware._thunderbolt(data, {"boltctl": source})
    assert findings and findings[0].actions == ()


def test_probe_answers_are_reused_until_a_device_changes(machine, probes, tmp_path):
    tree = tmp_path / "sys"
    shutil.copytree(case("badusb"), tree, symlinks=True)
    hardware.collect(tree, IDS)
    first = len(probes.calls)
    hardware.collect(tree, IDS)
    assert len(probes.calls) == first
    (tree / "bus" / "usb" / "devices" / "1-1").unlink(missing_ok=True)
    hardware.collect(tree, IDS)
    assert len(probes.calls) == 2 * first


def test_the_page_refreshes_this_section_every_two_seconds():
    assert hardware.REFRESH_SECONDS == 2


def test_devices_is_the_public_list_for_the_found_stick_guide():
    found = hardware.devices(case("hub"), IDS)
    assert [device["name"] for device in found] == ["1-4", "1-4.1", "1-4.2", "1-4.3"]
    stick = found[1]
    assert stick["authorized"] is True and stick["product_name"] == "Cruzer Blade"
    (part,) = stick["interfaces"]
    assert part["authorized"] is True and part["made"] == [{"kind": "disk", "name": "sdc"}]
    assert hardware.devices(Path("/nonexistent")) == []


def test_report_descriptors_are_read_for_what_they_say():
    keyboard = bytes.fromhex("05010906a101050719e029e715002501750195088102c0")
    fido = bytes.fromhex("06d0f10901a1010920150026ff0075089540810209219102c0")
    assert usb_sysfs.report_usages(keyboard) == [(0x01, 0x06)]
    assert usb_sysfs.report_usages(fido) == [(0xF1D0, 0x01)]
    assert usb_sysfs.report_usages(b"\xfe") == [] and usb_sysfs.report_usages(b"") == []
    assert usb_sysfs.report_usages(bytes([0x0B, 0x06, 0x00, 0x01, 0x00, 0xA1, 0x01])) == [(1, 6)]


def test_descriptors_that_are_cut_short_or_looping_fail_safely():
    assert usb_sysfs.descriptor_interfaces(b"\x00\x04") == []
    assert usb_sysfs.descriptor_interfaces(b"\x09\x04\x00\x00") == []
    interface = bytes([9, 4, 0, 0, 1, 8, 6, 0x50, 0])
    assert usb_sysfs.descriptor_interfaces(interface * 3)[0]["class"] == "08"


def test_usb_ids_stops_at_the_class_list():
    found = usb_ids.names(IDS[0], frozenset({("8087", "0029"), ("1209", "beef")}))
    assert found["8087:0029"] == {"vendor": "Intel Corp.", "product": "AX200 Bluetooth"}
    assert found["1209:beef"] == {"vendor": "Generic", "product": ""}


async def test_the_hardware_card_shows_on_the_page(monkeypatch, machine, sys_root):
    from textual.app import App

    from athena.tools.recon.pane import ReconCard, ReconPane

    data = machine(sys_root)
    monkeypatch.setattr(hardware, "collect", lambda: data)

    class Host(App):
        def compose(self):
            yield ReconPane()

    app = Host()
    async with app.run_test(size=(100, 40)) as pilot:
        for _ in range(60):
            await pilot.pause(0.05)
            card = app.query_one("#recon-card-hardware", ReconCard)
            if "Nothing odd" in str(card.render()):
                break
        text = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
        assert "1 USB device: 1 built in" in text and "Nothing odd found" in text
        assert "checked" in text


def test_an_empty_journal_with_devices_attached_is_not_read_as_nothing(machine, sys_root, probes):
    probes.overrides[hardware.JOURNAL] = ProbeResult(hardware.JOURNAL, "", 1, "failed")
    findings, checks = hardware.judge(machine(sys_root))
    assert checks_by_name(checks)["plug_events"] == "skipped"
    attached = next(f for f in findings if f.rule == "recon.usb.attached")
    assert "connect this boot" not in attached.detail
