"""The map: one tree of this machine, its network, its Bluetooth and the internet.

Everything here is made up or recorded: a scan's data is built by hand, the connections come from
the recorded `ss` output in tests/recon/fixtures, and nothing reads the real machine's network,
Bluetooth or files outside the test's own folders.
"""

import json
import re

import pytest
from rich.console import Console
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import asn, connections, netmap, network, radio, report
from athena.safety import probe
from athena.tools.recon import lan_store, map_data

runner = CliRunner()
RANGE = "192.168.1.0/24"
SELF = "192.168.1.10"
ROUTER = "192.168.1.1"
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", re.IGNORECASE)
HOSTILE = "[bold red]Evil\x1b[31m\x07 TV"
RECORDED = {
    "sockets": "ss-tunae.txt",
    "processes": "ss-tunap.txt",
    "routes": "ip-route-default.json",
    "routes6": "ip-6-route-default.json",
    "links": "ip-link.json",
    "neighbours": "ip-neigh.json",
    "dns": "resolvectl-status.txt",
}
# Remote addresses in the recorded ss output. None may ever reach the map.
REMOTE = ("203.0.113.1", "203.0.113.2", "203.0.113.3", "2001:db8:ff00::1", "2001:db8:ff01::2")
LOCAL = {
    "failure": "",
    "interfaces": [
        {
            "name": "wlan0",
            "bridge": False,
            "up": True,
            "networks": [RANGE],
            "addresses": [SELF],
        }
    ],
    "gateways": {"wlan0": ROUTER},
}


def mac(number: int) -> str:
    return f"02:00:5e:00:53:{number:02x}"


def scan_data(count: int = 32) -> dict:
    """A finished scan of a busy home network: a router offering UPnP, and `count` devices."""
    hosts = {
        ROUTER: {
            "mac": "00:00:5e:00:53:01",
            "maker": "Example Routers",
            "ports": [53, 80, 443],
            "upnp": {"igd": True, "device_types": ["urn:InternetGatewayDevice:1"]},
            "web": {"80": {"scheme": "http", "status": 200, "title": "Router", "server": ""}},
        }
    }
    kinds = [
        {"mdns": {"services": [{"type": "_googlecast._tcp"}], "names": ["Planted-Cast"]}},
        {"ports": [62078]},
        {"ports": [9100, 631], "mdns": {"services": [{"type": "_ipp._tcp"}]}},
        {"ports": [22, 445], "netbios": "PLANTED-PC"},
        {"ports": [1883]},
    ]
    for number in range(count):
        address = f"192.168.1.{20 + number}"
        hosts[address] = {"mac": mac(number + 2), "ping": True, **kinds[number % len(kinds)]}
    return {
        "range": RANGE,
        "self": [SELF],
        "gateway": ROUTER,
        "hosts": hosts,
        "stopped": "",
        "known": {},
        "previous_scans": 0,
    }


def bt_scan(count: int = 25) -> dict:
    devices = [{"kind": "headphones", "rssi": -50, "paired": True, "connected": True}]
    kinds = ["apple_device", "android", "find_my", "watch", "unknown"]
    for number in range(count - 1):
        devices.append(
            {
                "kind": kinds[number % len(kinds)],
                "rssi": -55 - number * 2,
                "address": "private",
                "name": "Planted-Phone",
                "seen": 1 + number % 3,
            }
        )
    return {"seconds": 20, "heard": count, "devices": devices}


@pytest.fixture
def outputs(command_output):
    found = {
        name: {"stdout": command_output(file), "failure": ""} for name, file in RECORDED.items()
    }
    found["accounts"] = {"stdout": "root:x:0:0::/root:/bin/bash\n", "failure": ""}
    for name in ("firewall_state", "firewall_services", "firewall_ports"):
        found[name] = {"stdout": "", "failure": "missing_program"}
    return found


@pytest.fixture
def conn(outputs, owner_db):
    reader, why = asn.open_database((owner_db,))
    return connections.assemble(outputs, reader, why)


def radio_data(scan: dict | None = None, names: bool = False) -> dict:
    data = {
        "names": names,
        "wifi": {"failure": "missing_program", "networks": []},
        "saved": {"failure": "missing_program"},
        "address": {"failure": "unreadable", "interfaces": []},
        "bluetooth": {
            "rfkill": {"failure": "", "radios": [{"type": "bluetooth", "soft": "unblocked"}]},
            "sysfs_adapters": 1,
            "service": "inactive",
            "enabled": "enabled",
        },
    }
    if scan is not None:
        data["scan"] = scan
    return data


def busy_map(conn, names: bool = False) -> dict:
    data = scan_data()
    findings, _checks = network.judge(data)
    kept = radio._kept_scan(bt_scan(), names)
    return netmap.merge(
        [network.graph(data)],
        radio.bluetooth_graph({**radio_data(), "names": names, "scan": kept}),
        connections.graph(conn),
        findings={"network": findings, "connections": connections.judge(conn)[0]},
        scope=[RANGE],
        bluetooth_state={"state": "Bluetooth is on", "remembering": True, "remembered": 30},
        names=names,
    )


def plain(lines) -> str:
    return "\n".join(line.plain for line in lines)


# ---- The tree


def test_the_map_reads_well_at_80_columns_with_many_devices(conn):
    graph = busy_map(conn)
    text = plain(netmap.lines(graph, width=80))
    assert all(len(line) <= 80 for line in text.splitlines()), [
        line for line in text.splitlines() if len(line) > 80
    ]
    lines = text.splitlines()
    assert lines[lines.index("") + 1].startswith("This machine")
    router = next(line for line in lines if "Router" in line)
    assert router.startswith("├─ Wi-Fi (wlp") and "! UPnP" in router
    for heading in (
        "Phones and tablets (",
        "TVs, streamers and speakers (",
        "Computers and storage (",
        "Smart home, cameras and printers (IoT) (",
        "Connected or paired (1)",
        "Only nearby (24)",
        "Internet · ",
    ):
        assert heading in text, heading
    # Every one of the 32 devices has its own line, under its group.
    assert sum(1 for n in graph["nodes"] if n["type"] == "device") == 32
    assert text.count("192.168.1.") >= 32
    assert "MQTT open" in text and "ports 9100 631" not in text  # Ports are sorted.
    assert "ports 631 9100" in text and "offers googlecast" in text
    assert "near (-50 dBm) · connected" in text and "seen in 3 searches" in text
    assert "Example Hosting" in text  # The organisations, by owner name.
    assert "Legend:" in text and "! worth a look" in text


def test_a_long_line_wraps_under_the_tree(conn):
    graph = busy_map(conn)
    rows = netmap.rows(graph)
    long = next(r for r in rows if len(r.first) + len(r.body.plain) > 50)
    wrapped = netmap.row_lines(long, 50)
    assert len(wrapped) > 1 and all(len(line.plain) <= 50 for line in wrapped)
    assert wrapped[1].plain.startswith(long.rest)


def test_more_than_a_screen_of_one_kind_is_cut_with_a_count(conn):
    data = scan_data(count=5 * 40)
    data["range"] = "192.168.0.0/23"
    graph = netmap.merge([network.graph(data)], None, connections.graph(conn), scope=[RANGE])
    text = plain(netmap.lines(graph))
    assert "and 10 more: athena recon network devices" in text


def test_ascii_when_piped_and_with_no_color(conn, monkeypatch):
    graph = busy_map(conn)
    monkeypatch.setattr(map_data, "read", lambda **kwargs: graph)
    for env in ({}, {"NO_COLOR": "1"}):
        result = runner.invoke(build_app(discover()), ["recon", "map"], env=env)
        assert result.exit_code == 0, result.output
        assert result.output.isascii(), [c for c in result.output if not c.isascii()][:5]
        assert "|- Wi-Fi (wlp" in result.output and "`- Bluetooth" in result.output
        assert "\x1b" not in result.output


def test_a_terminal_gets_box_drawing_and_colour(conn, monkeypatch):
    from athena.tools.recon import output

    graph = busy_map(conn)
    monkeypatch.setattr(map_data, "read", lambda **kwargs: graph)
    console = Console(force_terminal=True, width=100, color_system="standard", record=True)
    monkeypatch.setattr(output, "console", console)
    result = runner.invoke(build_app(discover()), ["recon", "map"], env={})
    assert result.exit_code == 0, result.output
    text = console.export_text(clear=False)
    assert "├─ Wi-Fi" in text and "└─ Bluetooth" in text
    styled = console.export_text(styles=True)
    assert "\x1b[" in styled


def test_no_hardware_or_remote_address_is_in_the_default_map(conn):
    graph = busy_map(conn)
    everything = json.dumps(graph) + plain(netmap.lines(graph))
    assert not MAC.search(everything), MAC.search(everything)
    for address in REMOTE:
        assert address not in everything
    for node in graph["nodes"]:
        assert "mac" not in node


def test_the_json_is_the_merged_graph(conn, monkeypatch, tmp_path):
    monkeypatch.setattr(connections, "collect", lambda: conn)
    monkeypatch.setattr(radio, "collect", lambda names=False, scan=None: radio_data(scan, names))
    result = runner.invoke(build_app(discover()), ["recon", "map", "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["command"] == {"tool": "recon", "name": "map"}
    graph = data["data"]
    assert graph["schema"] == netmap.SCHEMA
    assert {"this", "bluetooth", "internet"} <= {n["id"] for n in graph["nodes"]}
    assert {"from": "this", "to": "bluetooth", "link": "radio"} in graph["edges"]
    assert not MAC.search(result.stdout)
    for address in REMOTE:
        assert address not in result.stdout


def test_untrusted_text_stays_plain(conn):
    data = scan_data(count=1)
    memory = network.remember(network.empty_memory(), RANGE, network.devices(data), "now")
    network.label(memory, mac(2), HOSTILE)
    data["known"] = memory["ranges"][RANGE]["devices"]
    graph = netmap.merge(
        [network.graph(data)],
        radio.bluetooth_graph(
            {**radio_data(), "scan": {"devices": [{"kind": "phone", "label": "[link]x\x1b]8;;"}]}}
        ),
        connections.graph(conn),
        scope=[RANGE],
    )
    text = plain(netmap.lines(graph))
    assert "[bold red]Evil" in text and "[link]x" in text
    assert "\x1b" not in text and "\x07" not in text
    for row in netmap.rows(graph):
        assert not row.body.spans or all(isinstance(s.style, str) for s in row.body.spans)
        assert "bold red" not in {s.style for s in row.body.spans}


def test_names_show_only_when_asked_for(conn):
    hidden = plain(netmap.lines(busy_map(conn)))
    assert "Planted" not in hidden and "PLANTED" not in hidden
    assert "Names that devices gave about themselves are hidden" in hidden
    shown = plain(netmap.lines(busy_map(conn, names=True)))
    assert "Planted-Cast" in shown and "Planted-Phone" in shown


def test_what_is_missing_is_said_in_words(conn):
    nothing = netmap.merge([], None, connections.graph(conn), scope=[])
    text = plain(netmap.lines(nothing))
    assert "No network scan yet: your scope is empty" in text
    assert "athena recon network scope add RANGE" in text
    assert "Bluetooth memory is off" in text
    scoped = plain(netmap.lines(netmap.merge([], None, connections.graph(conn), scope=[RANGE])))
    assert "No network scan yet: run athena recon network scan" in scoped
    failed = netmap.merge([], None, {"read": False, "why": "missing_program"}, scope=[RANGE])
    assert "Couldn't read this machine's connections (missing_program)" in plain(
        netmap.lines(failed)
    )
    gone = netmap.merge([], None, None, bluetooth_state={"present": False})
    assert "No Bluetooth radio was found" in plain(netmap.lines(gone))


def test_the_map_from_memory_says_where_it_came_from(conn, monkeypatch):
    monkeypatch.setattr(network, "local", lambda: LOCAL)
    lan_store.add(RANGE, local=LOCAL)
    data = scan_data(count=3)
    lan_store.judge_and_remember(data, RANGE)
    lan_store.judge_and_remember(scan_data(count=3), RANGE)
    monkeypatch.setattr(connections, "collect", lambda: conn)
    monkeypatch.setattr(radio, "collect", lambda names=False, scan=None: radio_data(scan, names))
    result = runner.invoke(build_app(discover()), ["recon", "map"])
    assert result.exit_code == 0, result.output
    out = result.output
    assert "3 devices on your network (remembered)" in out
    assert "seen in 2 scans" in out
    assert "Athena remembers no ports or services" in out
    assert "athena recon map --scan" in out
    assert not MAC.search(out) and "192.168.1.2" not in out
    assert "Planted" not in out
    named = runner.invoke(build_app(discover()), ["recon", "map", "--names"]).output
    assert "Planted-Cast" in named


def test_the_bluetooth_memory_shows_when_it_is_on(conn, monkeypatch):
    from athena.domains.recon import bluetooth
    from athena.tools.recon import bluetooth_memory

    bluetooth_memory.set_enabled(True)
    sightings = [
        {"index": 0, "address": "00:00:5E:00:53:AA", "type": "public", "kind": "headphones"},
        {"index": 1, "address": "40:00:5E:00:53:BB", "type": "random", "kind": "android"},
    ]
    for _ in range(2):
        bluetooth_memory.remember([dict(s, rssi=-50) for s in sightings])
    summary = bluetooth.summary(bluetooth_memory.load())
    assert summary["more_than_once"] == 2
    monkeypatch.setattr(connections, "collect", lambda: conn)
    monkeypatch.setattr(radio, "collect", lambda names=False, scan=None: radio_data(scan, names))
    out = runner.invoke(build_app(discover()), ["recon", "map"]).output
    graph = json.loads(runner.invoke(build_app(discover()), ["recon", "map", "--json"]).stdout)
    adapter = next(n for n in graph["data"]["nodes"] if n["type"] == "adapter")
    assert "remembering 2 devices, 2 seen more than once" in adapter["facts"]
    assert "Remembered (2)" in out
    near = [n for n in graph["data"]["nodes"] if n["type"] == "bluetooth"]
    assert all("seen in 2 searches" in n["facts"] for n in near) and len(near) == 2
    assert "Bluetooth devices are from your memory (2 searches)" in out
    assert not MAC.search(out)


def test_scan_asks_for_each_and_a_no_still_draws_the_map(conn, monkeypatch):
    from athena.tools.recon import cli_network, cli_radio

    asked = []
    monkeypatch.setattr(network, "local", lambda: LOCAL)
    lan_store.add(RANGE, local=LOCAL)
    monkeypatch.setattr(cli_network, "terminal", lambda: True)
    monkeypatch.setattr(cli_radio, "terminal", lambda: True)
    monkeypatch.setattr(connections, "collect", lambda: conn)
    monkeypatch.setattr(radio, "collect", lambda names=False, scan=None: radio_data(scan, names))

    def search(seconds, names, yes, as_json):
        asked.append("bluetooth")
        raise __import__("typer").Exit(1)

    monkeypatch.setattr(cli_radio, "bluetooth_scan", search)
    monkeypatch.setattr(probe, "person_refused", lambda question: asked.append(question) or "No.")
    result = runner.invoke(build_app(discover()), ["recon", "map", "--scan", "--yes"])
    assert result.exit_code == 0, result.output
    assert "Nothing was sent" in result.output
    assert asked == [f"sudo password to scan {RANGE} now: ", "bluetooth"]
    assert "This machine" in result.output and "No network scan yet" in result.output


# ---- The page


def _snapshot(conn, scan=None):
    saved = json.loads(
        (
            __import__("pathlib").Path(__file__).parent / "fixtures" / "layout-snapshot.json"
        ).read_text()
    )
    saved["sections"]["connections"] = conn
    saved["sections"]["radio"] = radio_data(scan)
    return saved


def _host():
    from textual.app import App

    from athena.tools.recon.pane import ReconPane

    class Host(App):
        def compose(self):
            yield ReconPane()

    return Host()


def _screen(app) -> str:
    return "\n".join(strip.text for strip in app.screen._compositor.render_strips())


async def _wait(pilot, test, tries=100):
    for _ in range(tries):
        await pilot.pause(0.05)
        if test():
            return
    raise AssertionError("waited too long")


@pytest.fixture
def copied(monkeypatch):
    from athena.core import clipboard

    found = []
    monkeypatch.setattr(clipboard, "copy", found.append)
    return found


async def test_m_toggles_the_map_and_a_line_copies_with_its_details(conn, monkeypatch, copied):
    from athena.tools.recon.map_page import MapRow
    from athena.tools.recon.pane import ReconPane

    saved = _snapshot(conn)
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)
    app = _host()
    async with app.run_test(size=(100, 50)) as pilot:
        pane = app.query_one(ReconPane)
        await _wait(pilot, lambda: pane._map is not None)
        pane.focus()
        await pilot.press("m")
        await _wait(pilot, lambda: bool(app.query(MapRow)))
        screen = _screen(app)
        assert "This machine" in screen and "Internet" in screen and "Example Hosting" in screen
        assert not app.query_one("#recon-findings").display
        rows = list(app.query(MapRow))
        assert app.focused is rows[0]
        await pilot.press("down")
        assert app.focused is rows[1]
        await pilot.press("c")
        assert copied and copied[-1].startswith(rows[1].row.body.plain)
        detail = str(app.query_one("#recon-map-detail-text").render())
        assert detail and detail != "Nothing more to say about this line."
        # The mouse can select it like everything else on the page.
        rows[0].text_select_all()
        assert "This machine" in app.screen.get_selected_text()
        pane.focus()
        await pilot.press("m")
        await pilot.pause()
        assert app.query_one("#recon-findings").display
        assert not app.query_one("#recon-map").display


async def test_the_map_keeps_quit_in_the_footer_at_100_columns(conn, monkeypatch):
    from athena.tools.recon.map_page import MapRow
    from athena.tui.app import AthenaApp

    saved = _snapshot(conn)
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)
    app = AthenaApp(start=None)
    async with app.run_test(size=(100, 40)) as pilot:
        app.query_one("#tools").show_page("recon")
        await _wait(pilot, lambda: app.query("ReconPane") and app.query("ReconPane").first()._map)
        app.query("ReconPane").first().focus()
        await pilot.press("m")
        await _wait(pilot, lambda: bool(app.query(MapRow)))
        footer = app.screen._compositor.render_strips()[-1].text
        assert "q Quit" in footer
        status = str(app.query_one("#recon-status").render())
        assert "m: map" in status and "s: scan your network" in status


async def test_untrusted_text_stays_plain_on_the_page(conn, monkeypatch):
    from athena.tools.recon.map_page import MapRow

    saved = _snapshot(conn, {"devices": [{"kind": "phone", "label": HOSTILE}]})
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)
    app = _host()
    async with app.run_test(size=(100, 50)) as pilot:
        pane = app.query_one("ReconPane")
        await _wait(pilot, lambda: pane._map is not None)
        pane.focus()
        await pilot.press("m")
        await _wait(pilot, lambda: bool(app.query(MapRow)))
        screen = _screen(app)
        assert "[bold red]Evil" in screen and "\x1b" not in screen


async def test_s_with_no_scope_sends_nothing(conn, monkeypatch):
    from athena.tools.recon import lan_scan

    sent = []
    monkeypatch.setattr(lan_scan, "scan", lambda *a, **k: sent.append(1))
    saved = _snapshot(conn)
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        pane = app.query_one("ReconPane")
        pane.focus()
        await pilot.press("s")
        await _wait(pilot, lambda: any("scope is empty" in n.message for n in app._notifications))
        assert sent == [] and app.screen is pane.screen


async def test_s_asks_naming_the_range_and_scans_only_on_yes(conn, monkeypatch):
    from athena.tools.recon import lan_scan, map_page
    from athena.tui.report_view import ReportItem
    from athena.tui.widgets import ConfirmDialog

    monkeypatch.setattr(network, "local", lambda: LOCAL)
    lan_store.add(RANGE, local=LOCAL)
    sent = []
    answers = ["sudo didn't accept it.", ""]
    monkeypatch.setattr(map_page, "approve", lambda app, scope: answers.pop(0))

    def fake(item, local, rate, limit, **kwargs):
        sent.append(item["range"])
        return scan_data(count=4)

    monkeypatch.setattr(lan_scan, "scan", fake)
    saved = _snapshot(conn)
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)
    app = _host()
    async with app.run_test(size=(100, 50)) as pilot:
        pane = app.query_one("ReconPane")
        await _wait(pilot, lambda: pane._map is not None)
        pane.focus()
        await pilot.press("s")
        await _wait(pilot, lambda: isinstance(app.screen, ConfirmDialog))
        question = str(app.screen.query_one("Label").render())
        assert f"Scan {RANGE} now?" in question and "Only scan a network that's yours" in question
        await pilot.press("n")
        await pilot.pause()
        assert sent == [] and len(answers) == 2
        # Yes isn't enough: an agent can press y. The password has to be right too.
        await pilot.press("s")
        await _wait(pilot, lambda: isinstance(app.screen, ConfirmDialog))
        await pilot.press("y")
        await _wait(pilot, lambda: len(answers) == 1)
        await pilot.pause()
        assert sent == []
        await pilot.press("s")
        await _wait(pilot, lambda: isinstance(app.screen, ConfirmDialog))
        await pilot.press("y")
        await _wait(pilot, lambda: pane._network is not None)
        assert sent == [RANGE]
        await _wait(pilot, lambda: pane._map["sources"]["network"] == "scan")
        await _wait(pilot, lambda: "Network: 4 devices" in _screen(app))
        # Remembered like a scan from the CLI.
        assert lan_store.load_memory()["ranges"][RANGE]["scans"] == 1
        await _wait(
            pilot, lambda: any("on your network" in i.item.title for i in app.query(ReportItem))
        )


async def test_the_radio_card_shows_the_bluetooth_memory(conn, monkeypatch):
    from athena.tools.recon import bluetooth_memory

    saved = _snapshot(conn)
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        await _wait(pilot, lambda: "Bluetooth memory: off" in _screen(app))
    bluetooth_memory.set_enabled(True)
    bluetooth_memory.remember([{"index": 0, "address": "00:00:5E:00:53:AA", "type": "public"}])
    bluetooth_memory.remember([{"index": 0, "address": "00:00:5E:00:53:AA", "type": "public"}])
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        await _wait(pilot, lambda: "Remembering: 1 device" in _screen(app))
        assert "1 seen more than once" in _screen(app)


# ---- The page's reads: one worker per section, and stale results dropped.


async def test_a_slow_section_never_holds_back_another_card(conn, monkeypatch):
    import threading

    from athena.domains.recon import hardware

    release = threading.Event()
    monkeypatch.setattr(connections, "collect", lambda: conn)
    monkeypatch.setattr(
        radio, "collect", lambda names=False, scan=None: release.wait(5) and radio_data()
    )
    monkeypatch.setattr(hardware, "collect", lambda: {"built": False})
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        await _wait(pilot, lambda: "connections from" in _screen(app))
        radio_card = next(line for line in _screen(app).splitlines() if "Radio" in line)
        below = _screen(app).splitlines()
        assert "Reading..." in below[below.index(radio_card) + 1]
        release.set()


async def test_an_older_read_never_replaces_a_newer_one(conn, monkeypatch):
    saved = _snapshot(conn)
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        pane = app.query_one("ReconPane")
        await _wait(pilot, lambda: "hardware" in pane._judged)
        newest = pane._landed["hardware"]
        marker = ([], [])
        pane._landed_one("hardware", newest - 1 if newest > 1 else 0, marker, {})
        assert pane._judged["hardware"] is not marker


async def test_a_read_that_lands_after_the_page_closed_is_dropped(conn, monkeypatch):
    saved = _snapshot(conn)
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        pane = app.query_one("ReconPane")
        await _wait(pilot, lambda: "hardware" in pane._judged)
        await pane.remove()
        # Before the fix, this raised NoMatches for '#recon-card-hardware'.
        pane._landed_one("hardware", 99, report.judge(saved)["hardware"], {})
        pane._show(report.judge(saved))
