"""Radio (phase R4): Wi-Fi and Bluetooth around you, judged from what the machine already heard.

The probes are faked from the recorded fixtures, so nothing here runs nmcli, rfkill or busctl.
The most important tests plant a network name and a device name, and check that nothing Athena
prints by default, and no file it writes, ever holds them (decision 58).
"""

import importlib.util
import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import radio, render, report, section
from athena.safety import probe

runner = CliRunner()
PLANTED_NETWORK = "Planted-Cafe-7Q"
PLANTED_DEVICE = "Planted-Phone-7Q"
PLANTED_BSSID = "00\\:00\\:5e\\:00\\:53\\:7f"
# The network's and device's names, and their hardware addresses in every form they appear.
PLANTED = (PLANTED_NETWORK, PLANTED_DEVICE, "53:7f", "53\\:7f", "53-7F", "53:B0")


def _bluez(names=("Someone's Phone",), adapter=None) -> str:
    """BlueZ's reply over D-Bus, shaped like `busctl --json=short`."""

    def value(kind, data):
        return {"type": kind, "data": data}

    objects = {
        "/org/bluez/hci0": {
            "org.bluez.Adapter1": adapter
            or {"Powered": value("b", True), "Discoverable": value("b", False)}
        },
        "/org/bluez/hci0/dev_paired": {
            "org.bluez.Device1": {
                "Alias": value("s", "My Headphones"),
                "Paired": value("b", True),
                "Connected": value("b", True),
                "Address": value("s", "00:00:5E:00:53:AA"),
            }
        },
    }
    for number, name in enumerate(names):
        objects[f"/org/bluez/hci0/dev_{number}"] = {
            "org.bluez.Device1": {
                "Alias": value("s", name),
                "Paired": value("b", False),
                "RSSI": value("n", -60),
                "Address": value("s", f"00:00:5E:00:53:B{number}"),
            }
        }
    return json.dumps({"type": "a{oa{sa{sv}}}", "data": [objects]})


@pytest.fixture
def fake(monkeypatch, command_output):
    """Fake probes from the fixtures. Change `outputs` to change what a command says."""
    outputs = {
        radio.WIFI_LIST: probe.ProbeResult(radio.WIFI_LIST, command_output("nmcli-wifi.txt"), 0),
        radio.SAVED: probe.ProbeResult(radio.SAVED, command_output("nmcli-connections.txt"), 0),
        radio.RFKILL: probe.ProbeResult(radio.RFKILL, command_output("rfkill.json"), 0),
        radio.BT_SERVICE: probe.ProbeResult(radio.BT_SERVICE, "inactive\n", 3, "failed"),
        radio.BLUEZ: probe.ProbeResult(radio.BLUEZ, _bluez(), 0),
    }
    calls = []

    def run(argv, timeout=None):
        assert argv in probe.ALLOWED, argv
        calls.append(argv)
        return outputs.get(argv) or probe.ProbeResult(argv, failure="missing_program")

    monkeypatch.setattr(probe, "run", run)
    return outputs, calls


def _set(outputs, argv, stdout, code=0):
    outputs[argv] = probe.ProbeResult(argv, stdout, code, "" if code == 0 else "failed")


def _wifi(outputs, transform):
    text = outputs[radio.WIFI_LIST].stdout
    _set(outputs, radio.WIFI_LIST, transform(text))


@pytest.fixture
def machine(tmp_path) -> Path:
    """A /sys with one Wi-Fi card using a random address, and one Bluetooth radio."""
    root = tmp_path / "sys"
    card = root / "class" / "net" / "wlp2s0"
    (card / "wireless").mkdir(parents=True)
    (card / "address").write_text("02:00:5e:00:53:10\n")
    (card / "addr_assign_type").write_text("3\n")
    (card / "operstate").write_text("up\n")
    wired = root / "class" / "net" / "enp1s0"
    wired.mkdir()
    (wired / "address").write_text("00:00:5e:00:53:11\n")
    (root / "class" / "bluetooth" / "hci0").mkdir(parents=True)
    return root


def _judge(machine, names=False):
    data = radio.collect(names=names, sys_root=machine)
    findings, checks = radio.judge(data)
    return data, {f.rule: f for f in findings}, {c.id: c for c in checks}


def test_the_fixtures_give_counts_and_no_names(fake, machine):
    data, rules, checks = _judge(machine)
    stored = json.dumps(data)
    assert "Home-Network" not in stored and "Nearby-" not in stored
    assert "00:00:5e" not in stored.lower() and "02:00:5e" not in stored.lower()
    assert data["names"] is False and len(data["wifi"]["networks"]) == 13
    assert {c.status for c in checks.values()} == {"ran", "skipped"}
    assert checks["recon.radio.bluetooth_nearby"].status == "skipped"
    summary = rules["recon.wifi.summary"]
    assert summary.title == "13 Wi-Fi networks near you"
    assert "3 hidden" in summary.detail and "minutes old" in summary.detail
    assert "--names" in summary.detail and not summary.contains_external_text
    assert rules["recon.wifi.yours"].title == "Your Wi-Fi: WPA2, channel 100 (5 GHz)"
    assert rules["recon.wifi.yours"].severity == "info"
    assert "nothing to worry about" in rules["recon.wifi.yours"].detail
    assert rules["recon.wifi.open_nearby"].title == "2 open networks nearby"
    assert rules["recon.wifi.saved_places"].title == "Your computer remembers 11 Wi-Fi networks"
    assert "10 of them joined automatically" in rules["recon.wifi.saved_places"].detail
    assert rules["recon.wifi.address_random"].title == "Your Wi-Fi address is random"
    assert "recon.wifi.crowded" not in rules and "recon.wifi.twin" not in rules
    assert rules["recon.bt.radio"].title == "Bluetooth is on, but its service isn't running"
    assert "recon.bt.nearby" not in rules
    assert "Wireless Telegraphy Act 2006" in rules["recon.radio.reveals"].detail


def test_bluez_is_never_asked_while_its_service_is_stopped(fake, machine):
    _, calls = fake
    radio.collect(sys_root=machine)
    assert radio.BLUEZ not in calls
    assert not any("bluetoothctl" in argv for argv in calls)
    assert all("--rescan" not in argv or argv[-1] == "no" for argv in calls)


def test_every_finding_says_what_it_saw_means_and_what_to_do(fake, machine):
    outputs, _ = fake
    _set(outputs, radio.BT_SERVICE, "active\n")
    _wifi(
        outputs,
        lambda t: t.replace("*:", " :").replace(" :Home-Network:00\\", "*:Home-Network:00\\", 1),
    )
    findings, _ = radio.judge(radio.collect(names=True, sys_root=machine))
    assert len(findings) >= 8
    for finding in findings:
        lines = finding.detail.splitlines()
        assert lines[0].startswith("Saw: ") and lines[1].startswith("Means: "), finding.rule
        assert lines[2].startswith("Do: "), finding.rule
        assert finding.rule.startswith(("recon.wifi.", "recon.bt.", "recon.radio."))


def test_a_busy_channel_is_called_crowded(fake, machine):
    outputs, _ = fake
    # Be on the 2.4 GHz copy of the home network, on channel 11, where most others are.
    _wifi(
        outputs,
        lambda t: t.replace("*:", " :").replace(" :Home-Network:00\\", "*:Home-Network:00\\", 1),
    )
    _, rules, _ = _judge(machine)
    crowded = rules["recon.wifi.crowded"]
    assert crowded.title == "Your Wi-Fi shares its channel with 5 others"
    assert crowded.severity == "low" and crowded.confidence == "possible"
    assert "channel 1, 6 or 11" in crowded.detail
    # The other copy of your own network, on 5 GHz, isn't counted as a neighbour.
    assert "recon.wifi.twin" not in rules


def test_a_twin_with_weaker_security_is_flagged(fake, machine):
    outputs, _ = fake
    _wifi(outputs, lambda t: t.replace(":WPA2:82:", "::82:", 1))
    _, rules, _ = _judge(machine)
    twin = rules["recon.wifi.twin"]
    assert twin.severity == "medium" and twin.confidence == "possible"
    assert "evil twin" in twin.detail and "no security" in twin.detail
    assert "Home-Network" not in twin.detail


def test_a_twin_with_other_but_real_security_is_only_low(fake, machine):
    outputs, _ = fake
    _wifi(outputs, lambda t: t.replace(":WPA2:82:", ":WPA3:82:", 1))
    _, rules, _ = _judge(machine)
    assert rules["recon.wifi.twin"].severity == "low"


def test_open_wifi_of_your_own_is_said_plainly(fake, machine):
    outputs, _ = fake
    _wifi(outputs, lambda t: t.replace(":WPA2:62:", "::62:", 1))
    _, rules, _ = _judge(machine)
    assert rules["recon.wifi.yours"].severity == "medium"
    assert "no security" in rules["recon.wifi.yours"].title


def test_a_built_in_address_gets_the_way_to_change_it(fake, machine):
    (machine / "class/net/wlp2s0/address").write_text("00:00:5e:00:53:10\n")
    (machine / "class/net/wlp2s0/addr_assign_type").write_text("0\n")
    _, rules, _ = _judge(machine)
    finding = rules["recon.wifi.address_random"]
    assert finding.severity == "low" and finding.title == "Your Wi-Fi address isn't random"
    action = finding.actions[0]
    assert "wifi.cloned-mac-address" in action.argv and action.undo


def test_no_wifi_card_is_skipped_not_fine(fake, tmp_path):
    (tmp_path / "class" / "net" / "lo").mkdir(parents=True)
    _, rules, checks = _judge(tmp_path)
    assert checks["recon.radio.address"].status == "skipped"
    assert "recon.wifi.address_random" not in rules


@pytest.mark.parametrize(
    ("result", "status"),
    [
        (probe.ProbeResult(radio.WIFI_LIST, failure="missing_program"), "skipped"),
        (probe.ProbeResult(radio.WIFI_LIST, "", 8, "failed"), "failed"),
        (probe.ProbeResult(radio.WIFI_LIST, failure="timeout"), "failed"),
    ],
)
def test_an_unreadable_wifi_list_is_never_reported_as_fine(fake, machine, result, status):
    outputs, _ = fake
    outputs[radio.WIFI_LIST] = result
    findings, checks = radio.judge(radio.collect(sys_root=machine))
    assert {c.id: c.status for c in checks}["recon.radio.wifi"] == status
    assert not [f for f in findings if f.rule in ("recon.wifi.summary", "recon.wifi.yours")]
    assert radio.card(findings, checks)[0] == "Wi-Fi: couldn't read"
    assert section.state(checks) == section.PARTLY


def test_wifi_switched_off(fake, machine):
    outputs, _ = fake
    _set(outputs, radio.WIFI_LIST, "")
    _set(
        outputs,
        radio.RFKILL,
        outputs[radio.RFKILL].stdout.replace(
            '"phy0",\n         "soft": "unblocked"', '"phy0",\n         "soft": "blocked"'
        ),
    )
    findings, checks = radio.judge(radio.collect(sys_root=machine))
    assert any(f.title == "Wi-Fi is switched off" for f in findings)
    assert radio.card(findings, checks)[0] == "Wi-Fi is off"


def test_an_empty_list_does_not_claim_nothing_is_near(fake, machine):
    outputs, _ = fake
    _set(outputs, radio.WIFI_LIST, "")
    _, rules, _ = _judge(machine)
    assert "doesn't prove nothing is near" in rules["recon.wifi.summary"].detail


def test_saved_networks_unreadable(fake, machine):
    outputs, _ = fake
    outputs[radio.SAVED] = probe.ProbeResult(radio.SAVED, "", 8, "failed")
    _, rules, checks = _judge(machine)
    assert checks["recon.radio.saved"].status == "failed"
    assert "recon.wifi.saved_places" not in rules


def test_bluetooth_with_the_service_running(fake, machine):
    outputs, calls = fake
    _set(outputs, radio.BT_SERVICE, "active\n")
    data, rules, checks = _judge(machine)
    assert radio.BLUEZ in calls
    assert checks["recon.radio.bluetooth_nearby"].status == "ran"
    nearby = rules["recon.bt.nearby"]
    assert nearby.title == "1 Bluetooth device heard nearby"
    assert "Someone's Phone" not in json.dumps(data) and "Someone's Phone" not in nearby.detail
    assert "00:00:5E" not in json.dumps(data)
    assert "AirTag" in nearby.detail and nearby.actions[0].argv[0] == "bluetoothctl"
    assert rules["recon.bt.radio"].title == "Bluetooth is on"


def test_bluetooth_names_only_when_asked(fake, machine):
    outputs, _ = fake
    _set(outputs, radio.BT_SERVICE, "active\n")
    data, rules, _ = _judge(machine, names=True)
    assert "Someone's Phone" in rules["recon.bt.nearby"].detail
    assert rules["recon.bt.nearby"].contains_external_text
    assert "My Headphones" not in json.dumps(data) and "00:00:5E" not in json.dumps(data)


def test_a_discoverable_radio_gets_the_way_to_hide_it(fake, machine):
    outputs, _ = fake
    _set(outputs, radio.BT_SERVICE, "active\n")
    adapter = {"Powered": {"type": "b", "data": True}, "Discoverable": {"type": "b", "data": True}}
    _set(outputs, radio.BLUEZ, _bluez(adapter=adapter))
    _, rules, _ = _judge(machine)
    finding = rules["recon.bt.radio"]
    assert finding.severity == "low" and finding.title == "Bluetooth is on and discoverable"
    assert finding.actions[0].argv == ("bluetoothctl", "discoverable", "off")


def test_bluetooth_service_that_does_not_answer_failed(fake, machine):
    outputs, _ = fake
    _set(outputs, radio.BT_SERVICE, "active\n")
    outputs[radio.BLUEZ] = probe.ProbeResult(radio.BLUEZ, failure="timeout")
    _, rules, checks = _judge(machine)
    assert checks["recon.radio.bluetooth_nearby"].status == "failed"
    assert "recon.bt.nearby" not in rules


def test_bluetooth_switched_off(fake, machine):
    outputs, _ = fake
    _set(
        outputs,
        radio.RFKILL,
        outputs[radio.RFKILL].stdout.replace('"soft": "unblocked"', '"soft": "blocked"'),
    )
    _, rules, checks = _judge(machine)
    assert rules["recon.bt.radio"].title == "Bluetooth is off"
    assert checks["recon.radio.bluetooth_nearby"].status == "skipped"


def test_no_bluetooth_radio(fake, tmp_path):
    outputs, _ = fake
    _set(outputs, radio.RFKILL, json.dumps({"rfkilldevices": []}))
    (tmp_path / "class" / "net").mkdir(parents=True)
    _, rules, _ = _judge(tmp_path)
    assert rules["recon.bt.radio"].title == "No Bluetooth radio found"


def test_nothing_readable_at_all(fake, tmp_path, monkeypatch):
    monkeypatch.setattr(
        probe, "run", lambda argv, timeout=None: probe.ProbeResult(argv, failure="missing_program")
    )
    findings, checks = radio.judge(radio.collect(sys_root=tmp_path / "missing"))
    assert "ran" not in {c.status for c in checks}
    assert {f.rule for f in findings} == {"recon.radio.reveals"}
    assert radio.card(findings, checks)[0] == "Wi-Fi: couldn't read"


def test_names_are_shown_with_their_makers(fake, machine, tmp_path):
    oui = tmp_path / "oui.txt"
    oui.write_text("00-00-5E   (hex)\t\tICANN, IANA Department\n")
    data = radio.collect(names=True, sys_root=machine, oui_file=oui)
    rules = {f.rule: f for f in radio.judge(data)[0]}
    detail = rules["recon.wifi.summary"].detail
    assert "Home-Network (yours): WPA2" in detail and "Nearby-08" in detail
    assert "made by ICANN, IANA Department" in detail
    assert "(hidden)" in detail and rules["recon.wifi.summary"].contains_external_text
    # Hardware addresses are never kept, even with names. A random one has no maker.
    assert "00:00:5e" not in json.dumps(data).lower()
    assert data["wifi"]["networks"][3]["maker"] == ""


def test_untrusted_names_display_as_plain_text(fake, machine):
    outputs, _ = fake
    _wifi(outputs, lambda t: t.replace("Nearby-08", "[bold]Evil\x1b[31m‮"))
    findings, _ = radio.judge(radio.collect(names=True, sys_root=machine))
    lines = [line.plain for f in findings for line in render.finding_lines(f)]
    shown = "\n".join(lines)
    assert "[bold]Evil" in shown and "\x1b" not in shown and "‮" not in shown
    assert not any("Evil" in " ".join(a.argv) for f in findings for a in f.actions)


def test_the_same_snapshot_gives_the_same_findings(fake, machine):
    data = radio.collect(sys_root=machine)
    first = [f.to_dict() for f in radio.judge(data)[0]]
    again = [f.to_dict() for f in radio.judge(json.loads(json.dumps(data)))[0]]
    assert first == again


def test_the_card(fake, machine):
    outputs, _ = fake
    findings, checks = radio.judge(radio.collect(sys_root=machine))
    assert radio.card(findings, checks) == [
        "13 networks near you. n: names",
        "Yours: WPA2, channel 100",
        "Bluetooth: on",
    ]
    _wifi(outputs, lambda t: t.replace(":WPA2:82:", "::82:", 1))
    _set(outputs, radio.BT_SERVICE, "active\n")
    findings, checks = radio.judge(radio.collect(names=True, sys_root=machine))
    assert radio.card(findings, checks) == [
        "13 networks near you, names shown",
        "Yours: WPA2, channel 100, twin",
        "Bluetooth: 1 heard",
    ]
    assert section.state(checks) == section.CHECKED


def test_a_snapshot_from_before_r4_says_not_built():
    findings, checks = radio.judge({"built": False})
    assert findings == [] and checks[0].status == "skipped"
    assert radio.card(findings, checks)[0] == "Not looked at yet"


# ---- Names are never kept (decision 58, docs/recon-plan.md section 10).


def _plant(fake):
    outputs, _ = fake
    _wifi(
        outputs,
        lambda t: t + f" :{PLANTED_NETWORK}:{PLANTED_BSSID}:WPA2:40:6:2437 MHz\n",
    )
    _set(outputs, radio.BT_SERVICE, "active\n")
    _set(outputs, radio.BLUEZ, _bluez(names=(PLANTED_DEVICE,)))


def _written_files(tmp_path) -> list[Path]:
    roots = [tmp_path] + [
        Path(os.environ[name])
        for name in (
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            "XDG_RUNTIME_DIR",
            "HOME",
        )
    ]
    return [path for root in roots if root.exists() for path in root.rglob("*") if path.is_file()]


def test_planted_names_never_reach_default_output_or_any_file(fake, tmp_path, monkeypatch):
    _plant(fake)
    monkeypatch.chdir(tmp_path)
    app = build_app(discover())
    commands = [
        ["recon", "radio"],
        ["recon", "radio", "--json"],
        ["recon", "radio", "--json", "--stable"],
        ["recon"],
        ["recon", "--json"],
        ["recon", "radio", "--save-snapshot", str(tmp_path / "radio.json")],
        ["recon", "--save-snapshot", str(tmp_path / "all.json")],
        ["recon", "radio", "--from-snapshot", str(tmp_path / "radio.json"), "--names"],
    ]
    for arguments in commands:
        result = runner.invoke(app, arguments)
        assert result.exit_code == 0, (arguments, result.output)
        for planted in PLANTED:
            assert planted not in result.output, (arguments, planted)
    files = _written_files(tmp_path)
    assert tmp_path / "radio.json" in files and tmp_path / "all.json" in files
    for path in files:
        data = path.read_bytes()
        for planted in PLANTED:
            assert planted.encode() not in data, (path, planted)


needs_linux = pytest.mark.skipif(
    importlib.util.find_spec("athena.domains.system") is None, reason="needs the linux part"
)


@needs_linux
def test_debug_bundle_holds_no_nearby_wifi_names(fake, tmp_path):
    _plant(fake)
    bundle = tmp_path / "bundle.json"
    result = runner.invoke(build_app(discover()), ["debug-bundle", "--output", str(bundle)])
    assert result.exit_code == 0, result.output
    for planted in (PLANTED_NETWORK, "53:7f", "53\\:7f"):
        assert planted.encode() not in bundle.read_bytes()


@needs_linux
@pytest.mark.xfail(
    strict=True,
    reason="The linux part's debug-bundle saves busctl's raw BlueZ reply, which holds nearby "
    "devices' names and addresses when the Bluetooth service runs. Not recon's file to fix: "
    "see docs/handoff/recon-r4.md.",
)
def test_debug_bundle_holds_no_nearby_bluetooth_names(fake, tmp_path):
    _plant(fake)
    bundle = tmp_path / "bundle.json"
    runner.invoke(build_app(discover()), ["debug-bundle", "--output", str(bundle)])
    for planted in (PLANTED_DEVICE, "53:B0"):
        assert planted.encode() not in bundle.read_bytes()


def test_names_appear_only_when_asked_and_can_never_be_saved(fake, tmp_path):
    _plant(fake)
    app = build_app(discover())
    shown = runner.invoke(app, ["recon", "radio", "--names"])
    assert PLANTED_NETWORK in shown.output and PLANTED_DEVICE in shown.output
    assert "53:7f" not in shown.output
    as_json = runner.invoke(app, ["recon", "radio", "--names", "--json"])
    assert PLANTED_NETWORK in as_json.stdout
    saved = tmp_path / "named.json"
    refused = runner.invoke(app, ["recon", "radio", "--names", "--save-snapshot", str(saved)])
    assert refused.exit_code == 2 and not saved.exists()
    for path in _written_files(tmp_path):
        assert PLANTED_NETWORK.encode() not in path.read_bytes(), path


async def test_the_page_toggles_names_and_keeps_none(fake, tmp_path, monkeypatch):
    from textual.app import App

    from athena.tools.recon.pane import ReconPane

    _plant(fake)
    monkeypatch.setattr(radio, "SYS_ROOT", tmp_path)

    class Host(App):
        def compose(self):
            yield ReconPane()

    app = Host()

    def screen() -> str:
        return "\n".join(strip.text for strip in app.screen._compositor.render_strips())

    async def wait_for(text):
        for _ in range(80):
            await pilot.pause(0.05)
            if text in screen():
                return
        raise AssertionError(screen())

    async with app.run_test(size=(100, 60)) as pilot:
        await wait_for("n: names")
        assert PLANTED_NETWORK not in screen()
        app.query_one(ReconPane).focus()
        await pilot.press("n")
        await wait_for("names shown")
        pane = app.query_one(ReconPane)
        _, checks = pane._judged["radio"]
        detail = "\n".join(f.detail for f in pane._judged["radio"][0])
        assert PLANTED_NETWORK in detail
        await pilot.press("n")
        await wait_for("n: names")
        detail = "\n".join(f.detail for f in pane._judged["radio"][0])
        assert PLANTED_NETWORK not in detail
    for path in _written_files(tmp_path):
        assert PLANTED_NETWORK.encode() not in path.read_bytes(), path


def test_the_report_shape(fake, machine, monkeypatch):
    monkeypatch.setattr(radio, "SYS_ROOT", machine)
    snapshot = report.collect(("radio",))
    built = report.build(snapshot, "radio")
    assert built.status == "partial"  # Nearby Bluetooth wasn't read, and says so.
    assert all(c.id.startswith("recon.radio.") for c in built.checks)


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("what wifi networks are nearby", "radio.nearby"),
        ("is someone pretending to be my wifi", "radio.twin"),
        ("is my wifi channel crowded", "radio.crowded"),
        ("is my mac address random", "radio.address"),
        ("how many networks does my laptop remember", "radio.saved"),
    ],
)
def test_ask_knows_radio_questions(question, expected):
    from athena.core import ask

    result = ask.answer(question)
    assert result.kind == "answered" and result.best.entry.id == expected
