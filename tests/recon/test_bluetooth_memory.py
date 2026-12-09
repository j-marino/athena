"""A better Bluetooth search, the kinds it guesses, the owner's opt-in memory, and its graph.

As in test_bluetooth_scan.py, BlueZ is a fake bus answering like jeepney (variants as
`(signature, value)` pairs), and no program is ever started. Every address here is from the
documentation range 00:00:5E:00:53:xx, or a made-up random one.
"""

import json
import os
import stat
import subprocess

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import settings
from athena.core.registry import discover
from athena.domains.recon import bluetooth, radio
from athena.safety import probe
from athena.tools.recon import bluetooth_memory as memory
from athena.tools.recon import bluetooth_scan as bt
from athena.tools.recon import cli_radio

runner = CliRunner()
ADAPTER = "/org/bluez/hci0"
RFKILL_ON = json.dumps(
    {
        "rfkilldevices": [
            {"type": "bluetooth", "device": "hci0", "soft": "unblocked", "hard": "unblocked"}
        ]
    }
)
PLANTED_WIFI = "Planted-Home-Network-42"
# Apple's "nearby info" advert (type 0x10), as an iPhone in use sends it.
IPHONE_DATA = bytes([0x10, 0x05, 0x01, 0x18, 0x44, 0x00, 0x00])
IPHONE = {0x004C: ("ay", IPHONE_DATA)}
AIRPODS_DATA = bytes([0x07, 0x19, 0x01, 0x0E, 0x20])


def v(kind, value):
    return (kind, value)


def device(address, address_type="random", rssi=-50, name="", companies=None, **extra):
    properties = {
        "Address": v("s", address),
        "AddressType": v("s", address_type),
        "Paired": v("b", False),
        "Alias": v("s", name or address.replace(":", "-")),
    }
    if name:
        properties["Name"] = v("s", name)
    if rssi is not None:
        properties["RSSI"] = v("n", rssi)
    if companies:
        properties["ManufacturerData"] = v("a{qv}", companies)
    for key, value in extra.items():
        properties[key] = value
    return properties


class Bus:
    """A fake BlueZ. `during` are signals sent while searching; `after` what's listed at the end."""

    def __init__(self, during=(), after=None):
        self.during = list(during)
        self.after = after or {}
        self.calls, self.filters = [], []
        self.discovering = self.closed = False
        self.now = 0.0

    def clock(self):
        return self.now

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed, self.discovering = True, False

    def call(self, path, interface, member, signature=None, body=()):
        self.calls.append(member)
        if member == "GetManagedObjects":
            found = {ADAPTER: {"org.bluez.Adapter1": {"Powered": v("b", True)}}}
            if self.discovering:
                for number, properties in self.after.items():
                    found[f"{ADAPTER}/dev_{number}"] = {"org.bluez.Device1": properties}
            return (found,)
        if member == "SetDiscoveryFilter":
            self.filters.append((signature, body[0]))
        else:
            self.discovering = member == "StartDiscovery"
        return ()

    def watch(self):
        self.calls.append("watch")

    def signals(self, timeout):
        self.now += timeout
        found, self.during = self.during, []
        return found


def added(number, properties):
    return ("/", "InterfacesAdded", (f"{ADAPTER}/dev_{number}", {"org.bluez.Device1": properties}))


def changed(number, properties):
    return (f"{ADAPTER}/dev_{number}", "PropertiesChanged", ("org.bluez.Device1", properties, []))


def search(bus, **options):
    return bt.scan(10, connect=lambda: bus, clock=bus.clock, **options)


@pytest.fixture
def machine(monkeypatch):
    """Probes from a dict, with a Wi-Fi network planted to prove no place is kept."""
    state = {"bus": Bus()}

    def run(argv, timeout=None):
        assert argv in probe.ALLOWED, argv
        if argv == radio.BT_SERVICE:
            return probe.ProbeResult(argv, "active\n", 0)
        if argv == radio.BT_ENABLED:
            return probe.ProbeResult(argv, "disabled\n", 0)
        if argv == radio.RFKILL:
            return probe.ProbeResult(argv, RFKILL_ON, 0)
        if argv == radio.WIFI_LIST:
            line = f"*:{PLANTED_WIFI}:00\\:00\\:5E\\:00\\:53\\:01:WPA2:70:6:2437\n"
            return probe.ProbeResult(argv, line, 0)
        return probe.ProbeResult(argv, failure="missing_program")

    def no_programs(*args, **kwargs):
        raise AssertionError(f"a program was started: {args}")

    real_listen = bt._listen
    monkeypatch.setattr(probe, "run", run)
    monkeypatch.setattr(subprocess, "Popen", no_programs)
    monkeypatch.setattr(bt, "Bus", lambda: state["bus"])
    monkeypatch.setattr(
        bt,
        "_listen",
        lambda bus, heard, seconds, clock, cancel: real_listen(
            bus, heard, seconds, bus.clock, cancel
        ),
    )
    monkeypatch.setattr(cli_radio, "terminal", lambda: True)
    return state


def invoke(*arguments, input=None):
    return runner.invoke(build_app(discover()), ["recon", "radio", *arguments], input=input)


def said(result) -> str:
    return " ".join(result.output.split())


# ---- The search itself.


def test_the_search_sets_a_filter_for_low_energy_and_repeated_adverts():
    bus = Bus()
    found = search(bus)
    assert bus.filters == [("a{sv}", {"Transport": ("s", "auto"), "DuplicateData": ("b", True)})]
    assert bus.calls.index("SetDiscoveryFilter") < bus.calls.index("StartDiscovery")
    assert bus.calls[-1] == "StopDiscovery" and found["filtered"] is True


def test_a_service_refusing_the_filter_still_searches_and_says_less_was_heard():
    bus = Bus()
    real = bus.call

    def refusing(path, interface, member, *rest):
        if member == "SetDiscoveryFilter":
            raise bt.BusError("org.bluez.Error.NotSupported")
        return real(path, interface, member, *rest)

    bus.call = refusing
    found = search(bus)
    assert found["filtered"] is False and "StartDiscovery" in bus.calls
    findings, _ = radio.judge({"scan": radio._kept_scan(found, False)})
    scan = next(f for f in findings if f.rule == "recon.bt.scan")
    assert "didn't accept a search filter" in scan.detail


def test_devices_heard_only_in_signals_are_counted_and_the_strongest_signal_is_kept():
    # BlueZ forgets a device it hasn't heard for 30 seconds, so it may be gone from the final
    # list. The signals during the search still count it.
    phone = device("5A:00:00:00:53:01", rssi=-80, companies=IPHONE)
    bus = Bus(
        during=[
            added(1, phone),
            changed(1, {"RSSI": v("n", -45)}),
            changed(1, {"RSSI": v("n", -70)}),
            # Another adapter's device, and a signal for something else, are ignored.
            ("/", "InterfacesAdded", ("/org/bluez/hci1/dev_x", {"org.bluez.Device1": phone})),
            (f"{ADAPTER}/dev_1", "PropertiesChanged", ("org.bluez.Battery1", {}, [])),
        ],
        after={2: device("00:00:5E:00:53:02", "public", rssi=-90)},
    )
    found = search(bus)
    assert found["heard"] == 2 and found["new"] == 2
    first = found["devices"][0]
    assert first["kind"] == "apple_device" and first["rssi"] == -45 and first["signal"] == "near"
    assert first["address"] == "private" and found["devices"][1]["signal"] == "far"
    assert "watch" in bus.calls


def test_a_device_with_no_name_is_still_shown_by_kind_and_signal(machine):
    machine["bus"] = Bus(after={1: device("5A:00:00:00:53:01", rssi=-50, companies=IPHONE)})
    result = invoke("--bluetooth-scan", "--yes")
    assert result.exit_code == 0, result.output
    shown = said(result)
    assert "probably an iPhone or other Apple device: near, -50 dBm" in shown
    assert "1 of them looks like a phone, and 1 sent no name" in shown
    assert "open Bluetooth settings on the phone and keep it open while Athena searches" in shown
    assert "53:01" not in result.output


# ---- Kinds.


@pytest.mark.parametrize(
    ("arguments", "code", "maker"),
    [
        ({"companies": {0x004C: IPHONE_DATA}}, "apple_device", "Apple"),
        ({"companies": {0x004C: AIRPODS_DATA}}, "apple_headphones", "Apple"),
        ({"companies": {0x004C: bytes([0x12, 0x02, 0x00, 0x00])}}, "find_my", "Apple"),
        ({"companies": {0x004C: bytes([0x0E, 0x01, 0x00])}}, "iphone", "Apple"),
        ({"companies": {0x004C: b""}}, "apple", "Apple"),
        ({"companies": {0x0075: b"\x42\x09"}}, "samsung", "Samsung"),
        ({"companies": {0x0006: b"\x03\x00"}}, "windows", "Microsoft"),
        ({"companies": {0x00E0: b"\x00"}}, "android", "Google"),
        ({"companies": {0x067C: b"\x00"}}, "tag", "Tile"),
        ({"companies": {0x072F: b"\x00"}}, "phone", "OnePlus"),
        ({"companies": {0xFFFF: b"\x00"}}, "unknown", ""),
        ({"uuids": ("0000fef3-0000-1000-8000-00805f9b34fb",)}, "android", "Google"),
        ({"uuids": ("0000fe2c-0000-1000-8000-00805f9b34fb",)}, "fast_pair", "Google"),
        ({"uuids": ("00001812-0000-1000-8000-00805f9b34fb",)}, "input", ""),
        ({"device_class": 0x5A020C}, "phone", ""),  # phone, smartphone
        ({"device_class": 0x240404}, "headphones", ""),  # audio/video, wearable headset
        ({"device_class": 0x24043C}, "tv", ""),  # audio/video, display and loudspeaker
        ({"device_class": 0x00010C}, "computer", ""),  # computer, laptop
        ({"appearance": 0x00C1}, "watch", ""),  # watch, sports watch
        ({"appearance": 0x0941}, "headphones", ""),  # wearable audio device, earbud
        ({"icon": "audio-card"}, "speaker", ""),
        ({}, "unknown", ""),
    ],
)
def test_kinds_come_from_what_a_device_sends(arguments, code, maker):
    found = bluetooth.kind(**arguments)
    assert (found.code, found.maker) == (code, maker)
    assert found.text in bluetooth.KINDS.values()


def test_phone_makers_say_probably_and_signal_is_rough():
    assert bluetooth.kind(companies={0x004C: bytes([0x10, 0x01, 0x00])}).phone_like
    assert bluetooth.kind(companies={0x0075: b"\x00"}).phone_like
    assert not bluetooth.kind(companies={0x004C: AIRPODS_DATA}).phone_like
    assert all(
        text.startswith(("probably", "an Apple", "not sure")) for text in bluetooth.KINDS.values()
    )
    assert [bluetooth.nearness(r) for r in (-40, -60, -61, -78, -79, None)] == [
        "near",
        "near",
        "room",
        "room",
        "far",
        "unknown",
    ]
    assert bluetooth.apple_types(bytes([0x10, 0x01, 0xAA, 0x0C, 0x00, 0x07, 0x00])) == [
        0x10,
        0x0C,
        0x07,
    ]


def test_address_kinds():
    assert bluetooth.address_kind("00:00:5E:00:53:01", "public") == "public"
    assert bluetooth.address_kind("C0:00:00:00:53:01", "random") == "static"
    assert bluetooth.address_kind("5A:00:00:00:53:01", "random") == "private"
    assert bluetooth.address_kind("1A:00:00:00:53:01", "random") == "private"
    assert bluetooth.address_kind("nonsense", "random") == "unknown"


# ---- Memory: off by default.


def test_memory_is_off_by_default_and_a_search_keeps_nothing(machine):
    assert memory.enabled() is False
    machine["bus"] = Bus(after={1: device("5A:00:00:00:53:01", name="Planted-Phone")})
    result = invoke("--bluetooth-scan", "--yes", "--json")
    assert result.exit_code == 0, result.output
    assert not memory.path().exists()
    assert "5A:00" not in result.stdout and "sightings" not in result.stdout
    assert "Planted-Phone" not in result.stdout
    assert "Bluetooth memory" not in invoke("--bluetooth-scan", "--yes").stdout
    # The search itself only returns addresses when asked to remember.
    assert "sightings" not in search(Bus(after={1: device("5A:00:00:00:53:01")}))


def test_turning_it_on_and_off_is_said_plainly(machine):
    result = invoke("remember", "on")
    assert result.exit_code == 0 and memory.enabled()
    assert "never where you were" in said(result) and "several devices" in said(result)
    assert invoke("remember", "maybe").exit_code == 2
    result = invoke("remember", "off")
    assert result.exit_code == 0 and not memory.enabled()
    assert settings.get(memory.SETTING) is False


def test_the_memory_file_is_yours_only_and_holds_no_place(machine):
    invoke("remember", "on")
    machine["bus"] = Bus(
        after={
            1: device("5A:00:00:00:53:01", name="Planted-Phone", companies=IPHONE),
            2: device("00:00:5E:00:53:02", "public", rssi=-85),
        }
    )
    result = invoke("--bluetooth-scan", "--yes")
    assert result.exit_code == 0, result.output
    file = memory.path()
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert stat.S_IMODE(file.parent.stat().st_mode) == 0o700
    text = file.read_text()
    assert PLANTED_WIFI not in text and "53\\\\:01" not in text and "2437" not in text
    kept = json.loads(text)
    assert set(kept) == {"version", "searches", "devices"}
    assert set(kept["searches"][0]) == {"number", "at", "heard"}
    entry = next(d for d in kept["devices"] if d["name"] == "Planted-Phone")
    assert entry["addresses"] == [{"address": "5A:00:00:00:53:01", "type": "random"}]
    assert entry["kind"] == "apple_device" and entry["maker"] == "Apple"
    assert entry["seen_in"] == [1] and entry["strongest"] == -50
    assert set(entry) == {
        "id",
        "addresses",
        "how",
        "name",
        "label",
        "kind",
        "maker",
        "first_seen",
        "last_seen",
        "seen_in",
        "strongest",
        "pattern",
        "grouping",
    }
    # The report never shows addresses, even with remembering on, but shows the memory's names.
    assert "5A:00" not in result.output and "53:02" not in result.output
    assert "Bluetooth memory" in result.stdout
    # A second search: the phone has now been nearby twice, and its name is in the memory's list
    # without --names, since the owner turned remembering on to see it.
    again = invoke("--bluetooth-scan", "--yes")
    assert "Planted-Phone" in again.stdout and "5A:00" not in again.output
    # Nothing else in the data folder holds an address.
    for path in settings.data_dir().rglob("*"):
        if path.is_file() and path != file:
            assert "5A:00:00" not in path.read_text(errors="ignore"), path


def test_a_memory_file_that_cannot_be_written_is_said_not_hidden(machine, monkeypatch):
    invoke("remember", "on")

    def broken(data):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(memory, "save", broken)
    machine["bus"] = Bus(after={1: device("5A:00:00:00:53:01")})
    result = invoke("--bluetooth-scan", "--yes")
    assert result.exit_code == 0
    assert "couldn't be added to your Bluetooth memory" in said(result)


# ---- Counting searches, new and missing.


def test_more_than_one_search_new_and_seen_before_not_now(machine):
    invoke("remember", "on")
    lamp = device("00:00:5E:00:53:0A", "public", rssi=-70, name="Hall lamp")
    tv = device("C0:00:00:00:53:0B", "random", rssi=-75)
    machine["bus"] = Bus(after={1: lamp, 2: tv})
    invoke("--bluetooth-scan", "--yes")
    machine["bus"] = Bus(after={1: lamp})
    invoke("--bluetooth-scan", "--yes")
    machine["bus"] = Bus(after={1: lamp, 3: device("00:00:5E:00:53:0C", "public")})
    result = invoke("--bluetooth-scan", "--yes")
    shown = said(result)
    assert "1 has been nearby in more than one search" in shown
    assert "This time: 1 new, 1 seen before, and 1 seen before but not now" in shown
    summary = bluetooth.summary(memory.load())
    assert summary["searches"] == 3 and summary["more_than_once"] == 1
    lamp_entry = next(d for d in summary["devices"] if d["shown"] == "Hall lamp")
    assert lamp_entry["searches"] == 3 and lamp_entry["recent"] == 3 and lamp_entry["now"]
    tv_entry = next(d for d in summary["devices"] if d["how"] == "static")
    assert tv_entry["searches"] == 1 and not tv_entry["now"] and tv_entry["recent"] == 1
    listed = said(invoke("devices"))
    assert '"Hall lamp"' in listed and "seen in 3 of the last 3 searches" in listed
    assert "seen before, not now" in listed and "new this time" in listed
    assert "53:0A" not in listed


def test_seen_in_counts_only_the_last_five_searches():
    kept = bluetooth.empty()
    for number in range(7):
        sightings = [{"address": "00:00:5E:00:53:0A", "address_type": "public"}]
        kept, _ = bluetooth.record(kept, sightings if number in (0, 1, 6) else [], f"t{number}")
    entry = bluetooth.summary(kept)["devices"][0]
    assert entry["searches"] == 3 and entry["recent"] == 1
    assert "seen in 1 of the last 5 searches, 3 in all" in radio._memory_line(entry, 5)


# ---- Grouping rotating addresses.


def test_a_private_address_that_rotates_is_grouped_by_name_as_possible():
    first = [{"address": "5A:00:00:00:53:01", "address_type": "random", "name": "Pixel"}]
    later = [{"address": "4B:00:00:00:53:99", "address_type": "random", "name": "Pixel"}]
    kept, _ = bluetooth.record(bluetooth.empty(), first, "t1")
    kept, matched = bluetooth.record(kept, later, "t2")
    assert len(kept["devices"]) == 1 and matched[0]["grouping"] == "possible"
    assert len(matched[0]["addresses"]) == 2 and matched[0]["seen_in"] == [1, 2]
    line = radio._memory_line(bluetooth.summary(kept)["devices"][0], 2)
    assert "possibly the same device each time" in line


def test_grouping_by_advert_pattern_only_when_it_is_the_only_one():
    def phone(address):
        return {
            "address": address,
            "address_type": "random",
            "pattern": bluetooth.pattern({0x004C: IPHONE_DATA}),
        }

    kept, _ = bluetooth.record(bluetooth.empty(), [phone("5A:00:00:00:53:01")], "t1")
    kept, matched = bluetooth.record(kept, [phone("4B:00:00:00:53:02")], "t2")
    assert len(kept["devices"]) == 1 and matched[0]["grouping"] == "possible"
    # Two iPhones in one search look alike, so neither is grouped with the one before.
    kept, matched = bluetooth.record(
        kept, [phone("6C:00:00:00:53:03"), phone("7D:00:00:00:53:04")], "t3"
    )
    assert len(kept["devices"]) == 3 and all(m["seen_in"] == [3] for m in matched)


def test_fixed_addresses_are_the_same_device_for_sure():
    sightings = [
        {"address": "00:00:5E:00:53:0A", "address_type": "public", "name": "A"},
        {"address": "C0:00:00:00:53:0B", "address_type": "random", "name": "A"},
    ]
    kept, _ = bluetooth.record(bluetooth.empty(), sightings, "t1")
    kept, matched = bluetooth.record(kept, sightings, "t2")
    assert len(kept["devices"]) == 2 and {m["grouping"] for m in matched} == {"certain"}
    # A name alone never joins a fixed address to another device.
    other = [{"address": "00:00:5E:00:53:0F", "address_type": "public", "name": "A"}]
    kept, _ = bluetooth.record(kept, other, "t3")
    assert len(kept["devices"]) == 3


def test_an_odd_memory_file_is_read_safely(machine):
    file = memory.path()
    file.parent.mkdir(parents=True)
    file.write_text(json.dumps({"devices": [{"id": 3}, "x", {"id": "d1", "seen_in": "no"}]}))
    kept = memory.load()
    assert [d["id"] for d in kept["devices"]] == ["d1"] and kept["devices"][0]["seen_in"] == []
    file.write_text("not json")
    assert memory.load() == bluetooth.empty()


# ---- Labels and forgetting.


def _two_searches(machine):
    invoke("remember", "on")
    machine["bus"] = Bus(
        after={
            1: device("00:00:5E:00:53:0A", "public", rssi=-45, companies=IPHONE),
            2: device("00:00:5E:00:53:0B", "public", rssi=-90),
        }
    )
    invoke("--bluetooth-scan", "--yes")
    invoke("--bluetooth-scan", "--yes")


def test_labels_name_your_own_devices(machine):
    _two_searches(machine)
    result = invoke("name", "00:00:5e:00:53:0a", "My phone")
    assert result.exit_code == 0, result.output
    assert '"My phone"' in result.output
    assert invoke("name", "d99", "Nope").exit_code == 1
    assert invoke("name", "d1", "   ").exit_code == 2
    assert '"My phone"' in said(invoke("devices"))
    result = invoke("--bluetooth-scan", "--yes")
    assert 'your "My phone"' in said(result)
    data = json.loads(invoke("devices", "--json").stdout)
    assert any(d["shown"] == "My phone" and d["labelled"] for d in data["memory"]["devices"])
    assert "53:0A" not in json.dumps(data).upper()


def test_forget_one_or_everything(machine):
    _two_searches(machine)
    assert invoke("forget").exit_code == 2
    assert invoke("forget", "d1", "--all").exit_code == 2
    result = invoke("forget", "d2")
    assert result.exit_code == 0 and "Forgot d2" in result.output
    assert [d["id"] for d in memory.load()["devices"]] == ["d1"]
    assert invoke("forget", "d2").exit_code == 1
    result = invoke("forget", "--all")
    assert result.exit_code == 0 and "Forgot 1 device" in result.output
    assert not memory.path().exists()
    assert "memory is empty" in said(invoke("devices"))


def test_remember_off_keeps_what_is_there_until_forgotten(machine):
    _two_searches(machine)
    result = invoke("remember", "off")
    assert "stays until you run athena recon radio forget --all" in said(result)
    before = memory.path().read_text()
    invoke("--bluetooth-scan", "--yes")
    assert memory.path().read_text() == before


# ---- The graph.


def test_the_graph_has_the_adapter_each_device_and_how_they_are_linked(machine):
    _two_searches(machine)
    found = search(
        Bus(
            after={
                1: device("00:00:5E:00:53:0A", "public", rssi=-45, companies=IPHONE),
                2: device(
                    "00:00:5E:00:53:0C",
                    "public",
                    rssi=-65,
                    Paired=v("b", True),
                    Connected=v("b", True),
                    Class=v("u", 0x240404),
                ),
                3: device("00:00:5E:00:53:0D", "public", rssi=-70, Paired=v("b", True)),
            }
        ),
        remember=True,
    )
    found = memory.add_to_result(found)
    data = radio.collect(scan=found)
    graph = radio.bluetooth_graph(data)
    assert graph["searched"] is True
    adapter, *devices = graph["nodes"]
    assert adapter == {"id": "adapter", "type": "adapter", "label": "This computer's Bluetooth"}
    assert [d["kind"] for d in devices] == ["apple_device", "headphones", "unknown"]
    assert devices[0]["seen"] == 3 and devices[0]["signal"] == "near" and devices[0]["rssi"] == -45
    assert devices[1]["seen"] == 1 and devices[1]["signal"] == "room"
    assert [e["link"] for e in graph["edges"]] == ["nearby", "connected", "paired"]
    assert all(e["source"] == "adapter" for e in graph["edges"])
    assert {e["target"] for e in graph["edges"]} == {d["id"] for d in devices}
    assert "53:0" not in json.dumps(graph)
    assert radio.bluetooth_graph({})["nodes"] == [adapter]
    assert radio.bluetooth_graph({"scan": {"failure": "busy"}})["searched"] is False


def test_names_reach_the_graph_only_when_asked_for():
    scan = {"devices": [{"kind": "phone", "name": "Planted-Phone", "signal": "near"}]}
    assert "Planted-Phone" not in json.dumps(radio.bluetooth_graph(radio_data(scan, False)))
    assert radio.bluetooth_graph(radio_data(scan, True))["nodes"][1]["label"] == "Planted-Phone"


def radio_data(scan, names):
    return {"names": names, "scan": radio._kept_scan(scan, names)}


def test_no_file_mode_slips_with_a_loose_umask(machine):
    old = os.umask(0)
    try:
        _two_searches(machine)
    finally:
        os.umask(old)
    assert stat.S_IMODE(memory.path().stat().st_mode) == 0o600
