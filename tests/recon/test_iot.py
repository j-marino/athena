"""Smart devices: what they say they are, what's risky about them, and listening without asking.

The sockets here are fakes. `scripts/iot_lab.py` runs the same code against real ones.
"""

import json
import socket
import struct

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import grants
from athena.core.registry import discover
from athena.domains.recon import iot, netmap, network
from athena.safety import probe
from athena.tools.recon import cli_network, iot_wire, lan_hear, lan_scan, lan_store, lan_wire

RANGE, SELF = "192.168.1.0/24", "192.168.1.150"
ITEM = {"range": RANGE, "interface": "wlan0"}
LOCAL = {
    "failure": "",
    "interfaces": [
        {"name": "wlan0", "bridge": False, "up": True, "networks": [RANGE], "addresses": [SELF]}
    ],
    "gateways": {"wlan0": "192.168.1.1"},
}


def j(**values) -> bytes:
    return json.dumps(values).encode()


@pytest.mark.parametrize(
    ("read", "body", "want"),
    [
        (iot_wire.shelly, j(app="Plus1PM", ver="1.4.4", auth_en=False, name="Heater"),
         {"model": "Shelly Plus1PM", "firmware": "1.4.4", "locked": False}),
        (iot_wire.shelly, j(type="SHSW-25", fw="v1.14", auth=True),
         {"model": "Shelly SHSW-25", "locked": True, "why_open": ""}),
        (iot_wire.wled, j(ver="0.15.0", leds={}, name="Shelf"), {"model": "WLED"}),
        (iot_wire.hue, j(modelid="BSB002", swversion="19", name="L"), {"firmware": "19"}),
        (iot_wire.cast, j(name="Kitchen", cast_build_revision="1.5", ssid="Secret"),
         {"name": "Kitchen", "firmware": "1.5"}),
        (iot_wire.samsung, j(device={"modelName": "QE55", "name": "TV"}),
         {"model": "QE55", "kind": "tv"}),
        (iot_wire.roku, b"<device-info><model-name>Stick</model-name>"
         b"<software-version>12</software-version></device-info>",
         {"model": "Roku Stick", "firmware": "12"}),
        (iot_wire.wiz, j(result={"moduleName": "ESP01", "fwVersion": "1.2"}),
         {"model": "WiZ ESP01"}),
    ],
)  # fmt: skip
def test_each_device_is_read_for_a_few_named_fields(read, body, want):
    said = read(body)
    assert want.items() <= said.items()
    assert "Secret" not in json.dumps(said)


READERS = (
    iot_wire.shelly, iot_wire.wled, iot_wire.hue, iot_wire.cast, iot_wire.samsung, iot_wire.roku,
    iot_wire.wiz, iot_wire.kasa, iot_wire.coiot, iot_wire.tuya, iot_wire.notify,
)  # fmt: skip


@pytest.mark.parametrize("read", READERS)
@pytest.mark.parametrize(
    "body",
    [b"", b"{}", b"[1]", b"null", b"\xff" * 300, b"[" * 60_000, b"<a>", b"{" * 9,
     b"\x50\x1e\0\0\xff",
     j(result=3, device=3, system=3, leds=3), b'<!DOCTYPE x [<!ENTITY a "b">]><device-info/>'],
)  # fmt: skip
def test_junk_gives_nothing(read, body):
    assert read(body) == {}


def test_a_readers_text_is_cleaned_and_capped():
    said = iot_wire.shelly(j(app="\x1b[31mX\u202e" + "y" * 900, auth=False, ver="1"))
    assert "\x1b" not in said["model"] and "\u202e" not in said["model"]
    assert len(said["model"]) <= 60


def test_kasa_gives_its_name_and_never_its_position():
    info = {"alias": "Kettle", "model": "HS110", "sw_ver": "1.2", "latitude_i": 514000}
    packet = iot_wire._kasa_hide(json.dumps({"system": {"get_sysinfo": info}}).encode())
    said = iot_wire.kasa(packet)
    assert said["model"] == "Kasa HS110" and said["locked"] is False
    assert "514000" not in json.dumps(said)
    assert iot_wire._kasa_show(iot_wire.kasa_question()) == b'{"system":{"get_sysinfo":{}}}'


def test_only_a_device_that_hints_at_it_is_asked():
    assert iot_wire.questions({"ports": [80, 443], "maker": "Dell Inc."}) == []
    shelly = {"ports": [80], "maker": "Espressif Inc."}
    assert [q[1] for q in iot_wire.questions(shelly)] == ["/shelly"]
    assert not iot_wire.wants_kasa({"ports": [80], "maker": "Dell Inc."})
    assert not iot_wire.wants_wiz({"ports": [], "maker": "Wizardry Ltd"[3:]})


def device(**raw) -> dict:
    return network.devices({"range": RANGE, "hosts": {"192.168.1.9": {"ports": [], **raw}}})[0]


def said_by(kind: str, **values) -> dict:
    services = [{"type": kind, "instance": "", "port": None}]
    return {"names": [], "hosts": [], "services": services, "txt": {}, "iot": {kind: values}}


def rules(*hosts: dict) -> list[str]:
    numbered = {f"192.168.1.{n}": {"ports": [], **h} for n, h in enumerate(hosts, 20)}
    findings, _checks = network.judge({"range": RANGE, "hosts": numbered, "steps": {}})
    return [f.rule.removeprefix("recon.network.") for f in findings]


@pytest.mark.parametrize(
    ("flag", "waiting"), [("1", "HomeKit"), ("3", "HomeKit"), ("0", ""), ("2", ""), ("junk", "")]
)
def test_homekit_waiting_comes_from_the_first_status_bit(flag, waiting):
    lock = device(mdns=said_by("_hap._tcp", ci="6", sf=flag))
    assert lock["waiting"] == waiting and lock["kind"] == "smart_home" and lock["what"]
    assert ("waiting" in rules({"mdns": said_by("_hap._tcp", ci="6", sf=flag)})) is bool(waiting)


def test_matter_waiting_and_kind():
    bulb = device(mdns=said_by("_matterc._udp", dt="257", cm="1"))
    assert bulb["waiting"] == "Matter" and "light" in bulb["what"]
    assert device(mdns=said_by("_matterc._udp", dt="257", cm="0"))["waiting"] == ""


def test_no_password_needs_the_device_to_say_so():
    unlocked = {"identity": {"model": "Shelly 1", "locked": False, "why_open": "it says so"}}
    assert "no_password" in rules(unlocked)
    assert "no_password" not in rules({"identity": {"model": "Shelly 1", "locked": True}})
    assert "no_password" not in rules({"identity": {"model": "Hue"}})
    assert device()["locked"] is None


def test_risky_ports_are_named_once_each():
    assert rules({"ports": [5555]}, {"ports": [2375]}).count("risky_port") == 2
    assert "risky_port" not in rules({"ports": [80, 443, 22]})


def test_hostile_identity_values_are_dropped():
    odd = device(identity={"model": ["x"], "locked": "yes", "kind": "router", "name": {"a": 1}},
                 banners={"x": "y", "22": "\x1b[2Jhi"})  # fmt: skip
    assert odd["locked"] is None and odd["kind"] == "unknown"
    assert "\x1b" not in str(odd["banners"])


# ---- Agreeing to more


@pytest.fixture
def app(monkeypatch):
    def fake(item, local, rate, limit, progress=None, deep=False):
        calls.append(deep)
        return {"range": RANGE, "hosts": {}, "steps": {}, "deep": deep, "stopped": ""}

    calls: list[bool] = []
    monkeypatch.setattr(network, "local", lambda: LOCAL)
    monkeypatch.setattr(lan_scan, "scan", fake)
    monkeypatch.setattr(cli_network, "terminal", lambda: False)
    monkeypatch.setattr(probe, "person_refused", lambda question: pytest.fail("asked"))
    lan_store.add(RANGE, local=LOCAL)
    built = build_app(discover())
    return lambda *words: CliRunner().invoke(built, ["recon", "network", *words]), calls


def test_a_plain_grant_never_covers_a_deep_scan(app):
    run, calls = app
    grants.give("scan", RANGE, 2, 60)
    refused = run("scan", "--deep")
    assert refused.exit_code == 2 and calls == []
    assert f"athena agent allow deep-scan {RANGE}" in " ".join(refused.output.split())
    assert grants.active()[f"scan {RANGE}"][0] == 2  # Nothing was spent by the refusal.
    grants.give("deep-scan", RANGE, 1, 60)
    assert run("scan", "--deep").exit_code == 0 and calls == [True]
    assert run("scan").exit_code == 0 and calls == [True, False]


def test_what_a_deep_scan_sends_is_said_first():
    plain, deep = (network.what_is_sent(RANGE, 50, 120, d) for d in (False, True))
    assert deep.startswith(plain[:40]) and len(deep) > len(plain)
    for word in ("model", "firmware", "No password"):
        assert word.casefold() in deep.casefold()


def test_a_plain_scan_isnt_partial_because_it_was_plain():
    _f, checks = network.judge({"range": RANGE, "hosts": {}, "steps": {}})
    identify = next(c for c in checks if c.id.endswith(".identify"))
    assert identify.status == "skipped" and "--deep" in identify.reason
    data = {"range": RANGE, "interface": "", "seconds": 1, "sent": {}}
    ran = [c for c in checks if c.id.endswith(".identify")]
    report = cli_network._report(data, [], ran)
    assert report.status == "ok" and report.errors == ()


# ---- Listening


class Ear:
    """A socket that only hears. Sending, or connecting, fails the test."""

    made: list = []

    def __init__(self, *_):
        self.packets, self.options = [], []
        self.pair = socket.socketpair()
        Ear.made.append(self)

    def setsockopt(self, *words):
        self.options.append(words)

    def setblocking(self, _):
        pass

    def bind(self, place):
        if place[1] in BUSY:
            raise OSError(98, "Address already in use")
        self.place = place
        for source, packet in HEARD.get(place, []):
            self.packets.append((packet, (source, 1)))
            self.pair[1].send(b"x")

    def fileno(self):
        return self.pair[0].fileno()

    def recvfrom(self, _):
        self.pair[0].recv(1)
        return self.packets.pop(0)

    def close(self):
        for end in self.pair:
            end.close()

    def __getattr__(self, name):
        raise AssertionError(f"a listener used {name}")


HEARD: dict = {}
BUSY: set = set()


@pytest.fixture(autouse=True)
def quiet():
    HEARD.clear(), BUSY.clear(), Ear.made.clear()


def hear() -> dict:
    ticks = iter(range(10_000))
    return lan_hear.listen(
        ITEM, LOCAL, 10, make_socket=Ear, neighbours=lambda _: {}, makers=lambda _: {},
        clock=lambda: next(ticks) / 4,
    )  # fmt: skip


def test_listening_names_devices_and_sends_nothing():
    tuya = b"\x00\x00\x55\xaa" + bytes(20)
    HEARD[("255.255.255.255", 6667)] = [("192.168.1.30", tuya), ("10.9.9.9", tuya), (SELF, tuya)]
    HEARD[("192.168.1.255", 17500)] = [("192.168.1.31", b"{}")]
    notify = b"NOTIFY * HTTP/1.1\r\nNT: urn:x:device:MediaRenderer:1\r\nNTS: ssdp:alive\r\n\r\n"
    HEARD[lan_scan.SSDP] = [("192.168.1.32", notify)]
    query = lan_wire.dns_query([("_googlecast._tcp.local", 12)])
    HEARD[lan_scan.MDNS] = [("192.168.1.33", query), ("192.168.1.33", b"\xff" * 50)]
    data = hear()
    assert set(data["hosts"]) == {f"192.168.1.{n}" for n in (30, 31, 32, 33)}
    assert data["outside"] == 1 and data["packets"] == 7
    found = {d["address"]: d for d in network.devices(data)}
    assert found["192.168.1.30"]["models"] == ["Tuya smart device"]
    assert found["192.168.1.31"]["kind"] == "computer"
    assert found["192.168.1.33"]["asks_for"] == ["_googlecast._tcp"]
    findings, checks = network.judge_heard(data)
    heard = next(f for f in findings if f.rule == "recon.network.heard")
    assert heard.title.startswith("4 devices") and "No device was contacted" in heard.detail
    assert {c.status for c in checks if not c.id.endswith(".silent")} == {"ran"}


def test_a_busy_port_is_said_and_silence_isnt_called_empty():
    BUSY.update({1900, 6666, 6667})
    findings, checks = network.judge_heard(hear())
    failed = {c.id.rpartition(".")[2] for c in checks if c.status == "failed"}
    assert failed == {"hear_ssdp", "hear_tuya"}
    assert "says nothing about what's there" in findings[-1].detail


def test_listening_needs_this_machine_on_that_network():
    elsewhere = {**LOCAL, "interfaces": [{**LOCAL["interfaces"][0], "addresses": ["10.0.0.5"]}]}
    with pytest.raises(lan_scan.Refused):
        lan_hear.listen(ITEM, elsewhere, 10, make_socket=Ear)
    assert Ear.made == []


def test_an_older_shellys_announcement_gives_its_model():
    option = b"SHSW-25#AB12#2"
    head = b"\x50\x1e\0\1" + b"\xed" + struct.pack("!H", 3332 - 269) + bytes([len(option) - 13])
    assert iot_wire.coiot(head + option + b"\xff{}")["model"] == "Shelly SHSW-25"
    for cut in range(len(head + option)):
        iot_wire.coiot((head + option)[:cut])  # Never raises.


def test_tables_are_sound():
    for table in (iot.MATTER, iot.HOMEKIT):
        assert all(what and kind in network.KINDS for what, kind in table.values())
    assert not set(iot.DEEP_PORTS) & set(network.PORTS)


def test_a_device_on_the_map_carries_its_kind_and_what_to_fix():
    hosts = {
        "192.168.1.20": {"ports": [], "mac": "02:00:00:00:00:20",
                         "mdns": said_by("_hap._tcp", ci="6", sf="1")},
        "192.168.1.21": {"ports": [5555], "mac": "02:00:00:00:00:21"},
    }  # fmt: skip
    data = {"range": RANGE, "hosts": hosts, "steps": {}}
    findings, _checks = network.judge(data)
    drawn = netmap.merge([network.graph(data)], findings={"network": findings}, names=True)
    marks = {n.get("address"): [m["text"] for m in n["marks"]] for n in drawn["nodes"]}
    assert marks["192.168.1.20"] == ["waiting to be set up"]
    assert marks["192.168.1.21"] == ["risky port open"]
    assert any(n.get("kind_text") == "smart lock" for n in drawn["nodes"])
