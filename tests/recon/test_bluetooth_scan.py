"""The Bluetooth search and keeping Bluetooth off: asked for every time, always stopped, no root.

Nothing here touches a real radio or D-Bus. BlueZ is a fake bus that answers like jeepney does
(variants as `(signature, value)` pairs), and the probes answer from a dict the test changes. Any
program started outside the faked probes fails the test.
"""

import json
import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import radio, render, report
from athena.safety import probe
from athena.tools.recon import bluetooth_scan as bt
from athena.tools.recon import cli_radio

runner = CliRunner()
STRANGER = "Planted-Earbuds-9Z"
STRANGER_ADDRESS = "00:00:5E:00:53:9A"
RFKILL_ON = json.dumps(
    {
        "rfkilldevices": [
            {"type": "bluetooth", "device": "hci0", "soft": "unblocked", "hard": "unblocked"}
        ]
    }
)
RFKILL_SOFT = RFKILL_ON.replace('"soft": "unblocked"', '"soft": "blocked"')
RFKILL_HARD = RFKILL_ON.replace('"hard": "unblocked"', '"hard": "blocked"')


def v(kind, value):
    return (kind, value)


def objects(devices=(), powered=True):
    found = {
        "/org/bluez": {"org.bluez.AgentManager1": {}},
        "/org/bluez/hci0": {"org.bluez.Adapter1": {"Powered": v("b", powered)}},
        "/org/bluez/hci0/dev_paired": {
            "org.bluez.Device1": {
                "Alias": v("s", "My Headphones"),
                "Paired": v("b", True),
                "Address": v("s", "00:00:5E:00:53:AA"),
            }
        },
    }
    for number, (name, address, rssi) in enumerate(devices):
        properties = {
            "Alias": v("s", name),
            "Paired": v("b", False),
            "Address": v("s", address),
            "AddressType": v("s", "public"),
        }
        if rssi:
            properties["RSSI"] = v("n", -60)
        found[f"/org/bluez/hci0/dev_{number}"] = {"org.bluez.Device1": properties}
    return found


class FakeBus:
    """BlueZ on a fake system bus. Devices appear once discovery has started.

    Time is the bus's own clock, which moves on each time Athena waits for a signal, so a long
    search takes no real time. `signals` are delivered on the first wait.
    """

    def __init__(self, heard=((STRANGER, STRANGER_ADDRESS, True),), powered=True, fail=None):
        self.heard, self.powered, self.fail = heard, powered, fail or {}
        self.calls: list[str] = []
        self.filters: list = []
        self.discovering = False
        self.closed = False
        self.watched = False
        self.pending: list[tuple[str, str, tuple]] = []
        self.now = 0.0

    def clock(self):
        return self.now

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        # Closing the connection ends any search it started, as BlueZ does.
        self.closed = True
        self.discovering = False

    def call(self, path, interface, member, signature=None, body=()):
        self.calls.append(member)
        if member in self.fail:
            raise self.fail[member]
        if member == "GetManagedObjects":
            return (objects(self.heard if self.discovering else (), self.powered),)
        assert path == "/org/bluez/hci0" and interface == "org.bluez.Adapter1"
        if member == "SetDiscoveryFilter":
            assert signature == "a{sv}"
            self.filters.append(body[0])
            return ()
        self.discovering = member == "StartDiscovery"
        return ()

    def watch(self):
        self.watched = True

    def signals(self, timeout):
        self.now += timeout
        found, self.pending = self.pending, []
        return found


@pytest.fixture
def machine(monkeypatch):
    """Probes from a dict, a fake bus, no waiting, and no other programs at all."""
    state = {"service": "active", "enabled": "disabled", "rfkill": RFKILL_ON}
    calls: list[tuple[str, ...]] = []
    bus = FakeBus()

    def run(argv, timeout=None):
        assert argv in probe.ALLOWED, argv
        assert "sudo" not in argv and argv[:2] != ("systemctl", "start"), argv
        calls.append(argv)
        if argv == radio.BT_SERVICE:
            code = 0 if state["service"] == "active" else 3
            return probe.ProbeResult(
                argv, state["service"] + "\n", code, "" if code == 0 else "failed"
            )
        if argv == radio.BT_ENABLED:
            return probe.ProbeResult(argv, state["enabled"] + "\n", 0)
        if argv == radio.RFKILL:
            return probe.ProbeResult(argv, state["rfkill"], 0)
        return probe.ProbeResult(argv, failure="missing_program")

    def no_programs(*args, **kwargs):
        raise AssertionError(f"a program was started: {args}")

    monkeypatch.setattr(probe, "run", run)
    monkeypatch.setattr(subprocess, "Popen", no_programs)
    monkeypatch.setattr(bt, "Bus", lambda: bus)
    real_listen = bt._listen
    monkeypatch.setattr(
        bt,
        "_listen",
        lambda bus, heard, seconds, clock, cancel: real_listen(
            bus, heard, seconds, bus.clock, cancel
        ),
    )
    monkeypatch.setattr(cli_radio, "terminal", lambda: True)
    state["calls"], state["bus"] = calls, bus
    return state


def invoke(*arguments, input=None):
    return runner.invoke(build_app(discover()), ["recon", "radio", *arguments], input=input)


def said(result) -> str:
    """Everything printed, with the terminal's line wrapping undone."""
    return " ".join(result.output.split())


def judged_scan(data: dict):
    """Only the search's finding and check, from judging a snapshot with nothing else in it."""
    findings, checks = radio.judge(data)
    finding = next(f for f in findings if f.rule == "recon.bt.scan")
    check = next(c for c in checks if c.id == "recon.radio.bluetooth_scan")
    return finding, check


# ---- Asking first, every time.


def test_the_question_says_it_transmits_and_no_means_nothing_is_sent(machine):
    result = invoke("--bluetooth-scan", input="n\n")
    assert result.exit_code == 1 and machine["bus"].calls == []
    assert "A search transmits" in result.stderr and "Nothing was sent" in result.stderr
    assert "Search for 20 seconds now?" in result.stderr
    result = invoke("--bluetooth-scan", input="\n")
    assert machine["bus"].calls == []


def test_without_a_terminal_it_refuses_unless_yes_is_given_that_run(machine, monkeypatch):
    monkeypatch.setattr(cli_radio, "terminal", lambda: False)
    result = invoke("--bluetooth-scan")
    assert result.exit_code == 2 and machine["bus"].calls == []
    assert "no terminal to ask on" in said(result)
    result = invoke("--bluetooth-scan", "--yes")
    assert result.exit_code == 0 and machine["bus"].calls.count("StartDiscovery") == 1
    assert invoke("--yes").exit_code == 2


def test_yes_at_the_question_searches_once_and_shows_counts(machine):
    result = invoke("--bluetooth-scan", "--seconds", "5", input="y\n")
    assert result.exit_code == 0, result.output
    assert machine["bus"].calls.count("StartDiscovery") == 1
    assert "Bluetooth search: 1 device answered" in result.stdout
    # The report wraps its details, so read them as one line.
    shown = " ".join(result.stdout.split())
    assert "5-second search, 1 unpaired device answered (1 not heard before)" in shown
    assert "nothing to put back" in shown
    assert STRANGER not in result.output and "53:9A" not in result.output.upper()


def test_seconds_are_capped(machine):
    assert invoke("--bluetooth-scan", "--seconds", "300", input="y\n").exit_code == 2
    assert invoke("--bluetooth-scan", "--seconds", "60", input="y\n").exit_code == 0
    bus = FakeBus()
    assert bt.scan(300, connect=lambda: bus, clock=bus.clock)["seconds"] == 60
    # The whole minute is listened through, on the bus's clock.
    assert bus.now >= 60


# ---- Discovery always stops.


def test_discovery_stops_after_the_search():
    bus = FakeBus()
    found = bt.scan(3, connect=lambda: bus, clock=bus.clock)
    assert bus.calls == [
        "GetManagedObjects",
        "SetDiscoveryFilter",
        "StartDiscovery",
        "GetManagedObjects",
        "StopDiscovery",
    ]
    assert found["stopped"] and bus.closed and not bus.discovering


def test_ctrl_c_still_stops_discovery(monkeypatch):
    bus = FakeBus()

    def interrupted(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(bt, "_listen", interrupted)
    with pytest.raises(KeyboardInterrupt):
        bt.scan(10, connect=lambda: bus)
    assert bus.calls[-1] == "StopDiscovery" and bus.closed


def test_an_error_mid_search_still_stops_discovery():
    bus = FakeBus()
    real = bus.call

    def flaky(path, interface, member, *rest):
        if member == "GetManagedObjects" and bus.discovering:
            raise bt.BusError("org.freedesktop.DBus.Error.NoReply")
        return real(path, interface, member, *rest)

    bus.call = flaky
    found = bt.scan(3, connect=lambda: bus, clock=bus.clock)
    assert found["failure"] == "refused" and bus.calls[-1] == "StopDiscovery" and bus.closed


def test_a_failed_stop_is_said_and_the_connection_still_closes():
    bus = FakeBus(fail={"StopDiscovery": bt.BusError("org.bluez.Error.Failed")})
    found = bt.scan(3, connect=lambda: bus, clock=bus.clock)
    assert found["stopped"] is False and bus.closed
    finding, _ = judged_scan({"scan": found})
    assert "ends anyway once Athena disconnects" in finding.detail


def test_ctrl_c_in_the_cli_says_it_stopped_and_offers_the_way_back(machine, monkeypatch):
    machine["service"] = "inactive"

    def interrupted(*args):
        raise KeyboardInterrupt

    def started(*args, **kwargs):
        machine["service"] = "active"
        return True

    monkeypatch.setattr(bt, "_listen", interrupted)
    monkeypatch.setattr(cli_radio.typer, "confirm", started)
    result = invoke("--bluetooth-scan")
    assert result.exit_code == 130
    assert "The search was ended" in result.stderr
    assert "sudo systemctl stop bluetooth.service" in result.stderr
    assert machine["bus"].calls[-1] == "StopDiscovery"


def test_a_radio_powered_off_or_busy_searches_nothing():
    bus = FakeBus(powered=False)
    assert bt.scan(3, connect=lambda: bus)["failure"] == "powered_off"
    assert "StartDiscovery" not in bus.calls
    busy = FakeBus(fail={"StartDiscovery": bt.BusError("org.bluez.Error.InProgress")})
    assert bt.scan(3, connect=lambda: busy)["failure"] == "busy"
    assert "StopDiscovery" not in busy.calls

    def no_bus():
        raise bt.BusError("connect")

    found = bt.scan(3, connect=no_bus)
    assert found["failure"] == "no_service"
    finding, check = judged_scan({"scan": found})
    assert finding.title == "The Bluetooth search didn't run"
    assert check.status == "failed" and "says nothing about what's near you" in finding.detail


# ---- No root: Athena shows what to start, and never starts it.


def test_a_stopped_service_is_started_by_the_person_never_by_athena(machine, monkeypatch):
    machine["service"] = "inactive"
    result = invoke("--bluetooth-scan", input="n\n")
    assert result.exit_code == 1 and machine["bus"].calls == []
    assert "sudo systemctl start bluetooth.service" in result.stderr
    assert "Athena never uses sudo" in result.stderr
    # With --yes there's no one to wait for, so it stops there.
    result = invoke("--bluetooth-scan", "--yes")
    assert result.exit_code == 1 and machine["bus"].calls == []
    # Saying yes without having started it searches nothing.
    result = invoke("--bluetooth-scan", input="y\n")
    assert result.exit_code == 1 and machine["bus"].calls == []
    assert "hasn't been run yet" in result.stderr
    assert not any(argv[:2] == ("systemctl", "start") for argv in machine["calls"])


def test_the_state_before_is_offered_back_afterwards(machine, monkeypatch):
    machine["service"], machine["rfkill"] = "inactive", RFKILL_SOFT

    def person_starts_it(*args, **kwargs):
        machine["service"], machine["rfkill"] = "active", RFKILL_ON
        return True

    monkeypatch.setattr(cli_radio.typer, "confirm", person_starts_it)
    result = invoke("--bluetooth-scan")
    assert result.exit_code == 0, result.output
    assert "rfkill unblock bluetooth" in result.stderr
    assert "put Bluetooth back as it was before the search" in result.stdout
    assert "sudo systemctl stop bluetooth.service" in result.stdout
    assert "rfkill block bluetooth" in result.stdout
    data = json.loads(invoke("--bluetooth-scan", "--yes", "--json").stdout)
    scan = next(f for f in data["findings"] if f["rule"] == "recon.bt.scan")
    # The second run started with Bluetooth on, so there's nothing to put back.
    assert scan["actions"] == []


def test_a_hard_blocked_or_missing_radio_is_refused_before_asking(machine):
    machine["rfkill"] = RFKILL_HARD
    result = invoke("--bluetooth-scan", input="y\n")
    assert result.exit_code == 1 and "hardware switch" in result.stderr
    machine["rfkill"] = json.dumps({"rfkilldevices": []})
    result = invoke("--bluetooth-scan", input="y\n")
    assert result.exit_code == 1 and "no Bluetooth radio" in result.stderr
    assert machine["bus"].calls == []


def test_put_back_commands_are_fixed_never_built_from_answers():
    scan, _ = judged_scan({"scan": {"heard": 1, "restore": ["stop_service", "rm -rf ~", 3]}})
    assert [a.argv for a in scan.actions] == [("sudo", "systemctl", "stop", "bluetooth.service")]
    assert not any(a.safe_to_run for a in scan.actions)


# ---- Names: never kept, never addresses.


def test_names_and_makers_only_with_names_and_never_an_address(machine, tmp_path):
    oui = tmp_path / "oui.txt"
    oui.write_text("00-00-5E   (hex)\t\tICANN, IANA Department\n")
    machine["bus"].heard = (
        (STRANGER, STRANGER_ADDRESS, True),
        ("00-00-5E-00-53-9B", "00:00:5E:00:53:9B", True),
        ("Old-Cache-Entry", "00:00:5E:00:53:9C", False),
    )
    found = bt.scan(3, names=True, connect=lambda: machine["bus"], clock=machine["bus"].clock)
    assert found["heard"] == 2
    names = [item["name"] for item in found["devices"]]
    # BlueZ names a nameless device after its address. That's an address, so it's dropped.
    assert STRANGER in names and "" in names and "Old-Cache-Entry" not in names
    assert "53:9A" not in json.dumps(found).upper() and "53-9B" not in json.dumps(found).upper()
    result = invoke("--bluetooth-scan", "--names", input="y\n")
    assert STRANGER in result.stdout and "53:9A" not in result.stdout.upper()
    plain = invoke("--bluetooth-scan", input="y\n")
    assert STRANGER not in plain.output
    data = invoke("--bluetooth-scan", "--yes", "--json").stdout
    assert STRANGER not in data


def test_a_search_is_never_saved_and_names_reach_no_file(machine, tmp_path):
    for arguments in (
        ("--bluetooth-scan", "--save-snapshot", str(tmp_path / "s.json")),
        ("--bluetooth-scan", "--names", "--save-snapshot", str(tmp_path / "s.json")),
        ("--bluetooth-scan", "--from-snapshot", str(tmp_path / "s.json")),
    ):
        result = invoke(*arguments, input="y\n")
        assert result.exit_code == 2 and machine["bus"].calls == []
    invoke("--bluetooth-scan", "--names", input="y\n")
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
    for root in roots:
        for path in root.rglob("*") if root.exists() else ():
            if path.is_file():
                assert STRANGER not in path.read_text(errors="ignore"), path


def test_a_device_name_is_untrusted_text():
    nasty = "[bold]Phone\x1b[31m‮"
    finding, _ = judged_scan(
        {
            "names": True,
            "scan": {"heard": 1, "devices": [{"name": nasty, "maker": "[red]x", "named": True}]},
        }
    )
    detail = finding.detail
    assert "Phone" in detail and "[bold]" in detail
    assert "\x1b" not in detail and "‮" not in detail
    assert finding.contains_external_text


# ---- Nothing searches unless a person asked, that time.


def test_recon_and_the_background_job_never_search(machine, monkeypatch):
    def searched(*args, **kwargs):
        raise AssertionError("a Bluetooth search ran")

    monkeypatch.setattr(bt, "scan", searched)
    monkeypatch.setattr(bt, "Bus", searched)
    for arguments in (
        ["recon"],
        ["recon", "--json"],
        ["recon", "radio"],
        ["recon", "radio", "--names"],
    ):
        result = runner.invoke(build_app(discover()), arguments)
        assert result.exit_code == 0, result.output
    from athena.domains.system import background

    background.tick(send=lambda found: None)
    data = report.collect(report.DEFAULT)
    assert "scan" not in data["sections"]["radio"]


# ---- Keeping Bluetooth off for good.


def _keep_off(service="active", enabled="enabled", blocked=False, lasts=True):
    bt_data = {
        "rfkill": {
            "failure": "",
            "radios": [
                {
                    "type": "bluetooth",
                    "soft": "blocked" if blocked else "unblocked",
                    "hard": "unblocked",
                }
            ],
        },
        "sysfs_adapters": 1,
        "service": service,
        "enabled": enabled,
        "block_lasts": lasts,
    }
    findings, _ = radio.judge({"bluetooth": bt_data})
    return next((f for f in findings if f.rule == "recon.bt.keep_off"), None)


def test_a_running_or_enabled_service_gets_the_commands_to_keep_it_off():
    finding = _keep_off()
    assert [a.argv for a in finding.actions] == [
        ("sudo", "systemctl", "disable", "--now", "bluetooth.service"),
        ("rfkill", "block", "bluetooth"),
    ]
    assert finding.actions[0].undo == ("sudo", "systemctl", "enable", "--now", "bluetooth.service")
    assert finding.actions[1].undo == ("rfkill", "unblock", "bluetooth")
    # The report shows each undo under its command, not in the text.
    shown = "\n".join(line.plain for line in render.finding_lines(finding))
    assert "To undo: sudo systemctl enable --now bluetooth.service" in shown
    assert "To undo: rfkill unblock bluetooth" in shown
    assert "stays off after a restart" in finding.detail
    assert not any(a.safe_to_run for a in finding.actions)
    assert "won't start at boot" in _keep_off(enabled="disabled").detail
    assert "stopped, but starts at boot" in _keep_off(service="inactive").detail
    blocked = _keep_off(blocked=True)
    assert [a.argv[0] for a in blocked.actions] == ["sudo"]


def test_kept_off_already_offers_nothing():
    assert _keep_off(service="inactive", enabled="disabled") is None
    assert _keep_off(service="inactive", enabled="disabled", blocked=True) is None


def test_whether_a_block_lasts_is_said_from_this_machine(tmp_path):
    assert "forgotten at a restart" in _keep_off(lasts=False).detail
    assert "couldn't tell" in _keep_off(lasts=None).detail
    saved, cmdline = tmp_path / "rfkill", tmp_path / "cmdline"
    cmdline.write_text("BOOT_IMAGE=x ro quiet\n")
    assert radio.block_lasts(saved, cmdline) is None
    saved.mkdir()
    assert radio.block_lasts(saved, cmdline) is True
    cmdline.write_text("ro systemd.restore_state=0\n")
    assert radio.block_lasts(saved, cmdline) is False


# ---- The page.


def _host():
    from textual.app import App

    from athena.tools.recon.pane import ReconPane

    class Host(App):
        def compose(self):
            yield ReconPane()

    return Host()


async def _settle(pilot, app):
    await pilot.pause()
    await app.workers.wait_for_complete()
    await pilot.pause()


async def test_the_page_asks_before_searching_and_no_sends_nothing(machine):
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        await _settle(pilot, app)
        await pilot.press("b")
        await _settle(pilot, app)
        dialog = app.screen
        assert "A search transmits" in str(dialog.query_one("Label").render())
        await pilot.press("n")
        await _settle(pilot, app)
        assert machine["bus"].calls == []
        await pilot.press("b")
        await _settle(pilot, app)
        await pilot.press("y")
        await _settle(pilot, app)
        assert machine["bus"].calls.count("StartDiscovery") == 1
        findings, _ = app.query_one("ReconPane")._judged["radio"]
        assert any(f.rule == "recon.bt.scan" for f in findings)


async def test_the_page_shows_what_to_start_and_remembers_how_it_was(machine):
    machine["service"] = "inactive"
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        await _settle(pilot, app)
        pane = app.query_one("ReconPane")
        await pilot.press("b")
        await _settle(pilot, app)
        # No dialog: the person has to start it first, in a terminal.
        assert app.screen is pane.screen and machine["bus"].calls == []
        machine["service"] = "active"
        await pilot.press("b")
        await _settle(pilot, app)
        await pilot.press("y")
        await _settle(pilot, app)
        findings, _ = pane._judged["radio"]
        scan = next(f for f in findings if f.rule == "recon.bt.scan")
        assert [a.argv for a in scan.actions] == [
            ("sudo", "systemctl", "stop", "bluetooth.service")
        ]
        assert pane._bluetooth_before is None
