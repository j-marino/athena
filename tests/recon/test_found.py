"""The found-USB guide: its steps, and Athena's sysfs checks between them (plan 4.2 and 4.3)."""

import json
import os
import struct
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import guide_checks as guide

runner = CliRunner()
CONTROLLER = "devices/pci0000:00/0000:00:14.0/usb3"
KEYBOARD = (0x03, 0x01, 0x01)
STORAGE = (0x08, 0x06, 0x50)


def descriptors(*configs: list[tuple[int, int, int]], device_class: int = 0) -> bytes:
    """Raw USB descriptors, as sysfs shows them: the device's, then each configuration's."""
    device = bytes([18, 1, 0, 2, device_class, 0, 0, 64]) + bytes(10)
    raw = device
    for value, interfaces in enumerate(configs, 1):
        body = b"".join(
            bytes([9, 4, number, 0, 2, cls, sub, proto, 0])
            for number, (cls, sub, proto) in enumerate(interfaces)
        )
        raw += bytes([9, 2]) + struct.pack("<H", 9 + len(body)) + bytes([len(interfaces), value])
        raw += bytes([0, 0x80, 50]) + body
    return raw


def _link(root: Path, link: str, target: str) -> None:
    path = root / link
    path.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(os.path.relpath(root / target, path.parent), path)


def make_sys(
    root: Path,
    blocked: bool = False,
    stick: dict | None = None,
) -> Path:
    """A small sysfs tree: one controller, and optionally a stick in it."""
    controller = root / CONTROLLER
    controller.mkdir(parents=True)
    (controller / "authorized_default").write_text("0\n" if blocked else "1\n")
    (controller / "interface_authorized_default").write_text("0\n" if blocked else "1\n")
    _link(root, "bus/usb/devices/usb3", CONTROLLER)
    (root / "class" / "block").mkdir(parents=True)
    (root / "class" / "input").mkdir(parents=True)
    (root / "class" / "net").mkdir(parents=True)
    (root / "bus/usb/drivers/usb-storage").mkdir(parents=True)
    (root / "bus/usb/drivers/usbhid").mkdir(parents=True)
    if stick is None:
        return root
    name = stick.get("name", "3-1")
    device = f"{CONTROLLER}/{name}"
    (root / device).mkdir()
    (root / device / "authorized").write_text(f"{stick.get('authorized', 0)}\n")
    (root / device / "removable").write_text("removable\n")
    (root / device / "bDeviceClass").write_text(f"{stick.get('device_class', 0):02x}\n")
    (root / device / "product").write_text("[bold]USB DISK; rm -rf ~\n")
    configs = stick.get("configs", [[STORAGE]])
    (root / device / "descriptors").write_bytes(
        descriptors(*configs, device_class=stick.get("device_class", 0))
    )
    _link(root, f"bus/usb/devices/{name}", device)
    for number, (authorized, driver) in enumerate(stick.get("bound", [])):
        interface = f"{device}/{name}:1.{number}"
        (root / interface).mkdir()
        (root / interface / "authorized").write_text(f"{authorized}\n")
        (root / interface / "bInterfaceClass").write_text("08\n")
        if driver:
            _link(root, f"{interface}/driver", f"bus/usb/drivers/{driver}")
        _link(root, f"bus/usb/devices/{name}:1.{number}", interface)
    for disk in stick.get("disks", []):
        block = f"{device}/{name}:1.0/host0/target0:0:0/0:0:0:0/block/{disk}"
        (root / block).mkdir(parents=True)
        (root / block / "ro").write_text(f"{stick.get('ro', 0)}\n")
        (root / block / "size").write_text(f"{stick.get('sectors', 2048)}\n")
        _link(root, f"class/block/{disk}", block)
        for part in stick.get("partitions", []):
            (root / block / part).mkdir()
            (root / block / part / "partition").write_text("1\n")
            (root / block / part / "ro").write_text(f"{stick.get('part_ro', 0)}\n")
            _link(root, f"class/block/{part}", f"{block}/{part}")
    for number in range(stick.get("inputs", 0)):
        node = f"{device}/{name}:1.1/0003:1234:5678.0001/input/input{20 + number}"
        (root / node).mkdir(parents=True)
        _link(root, f"class/input/input{20 + number}", node)
    return root


@pytest.fixture
def kde_off(tmp_path, monkeypatch):
    """A home folder where KDE's automounter is turned off."""
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "KDE")
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    (home / ".config" / "kded5rc").write_text("[Module-device_automounter]\nautoload=false\n")
    return home


def state(root: Path, home: Path) -> dict:
    return guide.read_state(root, home)


def test_this_machine_trusts_every_device_so_step_a_is_not_done(sys_root, kde_off):
    result = guide.check("a", state(sys_root, kde_off))
    assert result.status == "not_yet"
    assert "4 of 4 controllers still trust" in result.lines[0]
    # The built-in Bluetooth radio is allowed, so it isn't mistaken for a stick waiting.
    assert guide.check("b", state(sys_root, kde_off)).status == "not_yet"


def test_blocked_controllers_and_no_automount_pass_step_a(tmp_path, kde_off):
    result = guide.check("a", state(make_sys(tmp_path / "sys", blocked=True), kde_off))
    assert result.status == "done"
    assert "block new devices" in result.lines[0] and "Auto-mount: off" in result.lines[1]


def test_automount_on_stops_step_a(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "KDE")
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    (home / ".config" / "kded_device_automounterrc").write_text(
        "[General]\nAutomountOnPlugin=true\n"
    )
    result = guide.check("a", state(make_sys(tmp_path / "sys", blocked=True), home))
    assert result.status == "not_yet" and "Turn auto-mount off" in result.lines[-1]


def test_an_unknown_desktop_says_it_could_not_tell(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "Sway")
    home = tmp_path / "home"
    home.mkdir()
    found = guide.automount(home)
    assert found["state"] == "unknown" and "couldn't tell" in found["why"]


def test_a_storage_only_stick_passes_step_b_and_fills_in_its_names(tmp_path, kde_off):
    root = make_sys(tmp_path / "sys", blocked=True, stick={"configs": [[STORAGE]]})
    read = state(root, kde_off)
    result = guide.check("b", read)
    assert result.status == "done" and result.stick == "3-1"
    assert any("storage (class 08)" in line for line in result.lines)
    stick = guide.with_partitions(read, guide.stick_of(read, "3-1"))
    commands = [c.text for step in guide.steps(stick) for c in step.commands]
    assert "echo 1 | sudo tee /sys/bus/usb/devices/3-1/authorized" in commands
    assert "echo 1 | sudo tee /sys/bus/usb/devices/3-1:1.0/authorized" in commands
    # A stick chooses its own product name. It never reaches a command.
    assert not any("rm -rf" in command or "bold" in command for command in commands)


@pytest.mark.parametrize(
    ("stick", "said"),
    [
        ({"configs": [[STORAGE, KEYBOARD]]}, "can type like a keyboard"),
        ({"configs": [[STORAGE], [STORAGE, KEYBOARD]]}, "can type like a keyboard"),
        ({"configs": [[STORAGE, (0x02, 0x06, 0x00)]]}, "a network part"),
        ({"configs": [[STORAGE, (0xE0, 0x01, 0x03)]]}, "a wireless part"),
        ({"configs": [[(0x09, 0, 0)]], "device_class": 9}, "a hub"),
    ],
)
def test_a_stick_that_can_type_or_add_a_network_ends_the_guide(tmp_path, kde_off, stick, said):
    result = guide.check("b", state(make_sys(tmp_path / "sys", blocked=True, stick=stick), kde_off))
    assert result.status == "stop"
    assert result.lines[0] == "Unplug it. This stick is pretending to be something else."
    assert any(said in line for line in result.lines)


def test_a_device_with_no_storage_at_all_ends_the_guide(tmp_path, kde_off):
    stick = {"configs": [[(0x01, 0x01, 0x00)]]}
    result = guide.check("b", state(make_sys(tmp_path / "sys", blocked=True, stick=stick), kde_off))
    assert result.status == "stop" and any("no storage part" in line for line in result.lines)


def test_a_vendor_part_is_named_and_left_blocked(tmp_path, kde_off):
    stick = {"configs": [[STORAGE, (0xFF, 0, 0)]]}
    result = guide.check("b", state(make_sys(tmp_path / "sys", blocked=True, stick=stick), kde_off))
    assert result.status == "done"
    assert "Step c leaves a part only its maker's software knows blocked." in result.lines


def test_a_stick_let_in_at_once_is_a_stop(tmp_path, kde_off):
    root = make_sys(tmp_path / "sys", stick={"authorized": 1, "bound": [(1, "usb-storage")]})
    result = guide.check("b", state(root, kde_off), baseline=set())
    assert result.status == "stop" and "let in at once" in result.lines[0]


def test_step_c_passes_when_only_storage_has_a_driver(tmp_path, kde_off):
    stick = {"authorized": 1, "bound": [(1, "usb-storage"), (0, "")], "disks": ["sdb"]}
    stick["configs"] = [[STORAGE, (0xFF, 0, 0)]]
    result = guide.check("c", state(make_sys(tmp_path / "sys", blocked=True, stick=stick), kde_off))
    assert result.status == "done" and "Its disk: sdb." in result.lines[0]


def test_step_c_stops_if_another_part_got_a_driver_or_a_keyboard_appeared(tmp_path, kde_off):
    stick = {"authorized": 1, "bound": [(1, "usb-storage"), (1, "usbhid")], "inputs": 1}
    root = make_sys(tmp_path / "sys", blocked=True, stick=stick)
    result = guide.check("c", state(root, kde_off), stick="3-1")
    assert result.status == "stop"
    assert any("usbhid" in line for line in result.lines)
    assert any("input device" in line for line in result.lines)


def test_step_d_reads_ro_for_the_disk_and_each_partition(tmp_path, kde_off):
    stick = {"authorized": 1, "bound": [(1, "usb-storage")], "disks": ["sdb"]}
    stick["partitions"] = ["sdb1"]
    writable = state(make_sys(tmp_path / "one", blocked=True, stick=stick), kde_off)
    assert guide.check("d", writable, stick="3-1").status == "not_yet"
    stick |= {"ro": 1, "part_ro": 1}
    read_only = state(make_sys(tmp_path / "two", blocked=True, stick=stick), kde_off)
    result = guide.check("d", read_only, stick="3-1")
    assert result.status == "done"
    assert "  /sys/class/block/sdb1/ro reads 1" in result.lines
    device = guide.with_partitions(read_only, guide.stick_of(read_only, "3-1"))
    step_d = guide.steps(device)[3]
    assert step_d.commands[0].text == "sudo blockdev --setro /dev/sdb /dev/sdb1"


@pytest.mark.parametrize(
    "name", ["sdb;reboot", "sdaaaa", "nvme0n1", "sdb$(id)", "sdb\n", "SDB", "sd b"]
)
def test_a_disk_name_that_fails_the_pattern_never_reaches_a_command(name):
    assert not guide.DISK.fullmatch(name)
    commands = [
        c.text for step in guide.steps({"name": "3-1", "disks": [name]}) for c in step.commands
    ]
    assert all(name not in command for command in commands)
    assert any("/dev/sdX" in command for command in commands)


@pytest.mark.parametrize("name", ["3-1; reboot", "usb3", "3-1:1.0", "../3-1", "3-1 "])
def test_a_device_name_that_fails_the_pattern_never_reaches_a_command(name):
    commands = [c.text for step in guide.steps({"name": name}) for c in step.commands]
    assert all(name not in command for command in commands)


def test_a_badly_named_block_device_is_never_read_as_the_sticks(tmp_path, kde_off):
    stick = {"authorized": 1, "bound": [(1, "usb-storage")], "disks": ["sdb;reboot"]}
    read = state(make_sys(tmp_path / "sys", blocked=True, stick=stick), kde_off)
    assert read["devices"][0]["disks"] == []


def test_step_e_compares_the_image_with_the_stick(tmp_path, kde_off):
    stick = {"authorized": 1, "bound": [(1, "usb-storage")], "disks": ["sdb"], "sectors": 4}
    read = state(make_sys(tmp_path / "sys", blocked=True, stick=stick), kde_off)
    copy = tmp_path / "found.img"
    copy.write_bytes(b"\0" * 2048)
    result = guide.check("e", read, "3-1", image=guide.image_facts(copy))
    assert result.status == "done" and "same size as the stick" in result.lines[1]
    assert result.lines[2].startswith("SHA-256: ")
    copy.write_bytes(b"\0" * 1000)
    assert guide.check("e", read, "3-1", image=guide.image_facts(copy)).status == "not_yet"
    missing = guide.image_facts(tmp_path / "nothing.img")
    assert guide.check("e", read, "3-1", image=missing).status == "not_yet"


def test_step_f_wants_the_stick_gone_and_trust_back(tmp_path, kde_off):
    still_blocked = state(make_sys(tmp_path / "one", blocked=True), kde_off)
    result = guide.check("f", still_blocked, stick="3-1")
    assert result.status == "not_yet" and "aren't back as they were" in result.lines[1]
    restored = state(make_sys(tmp_path / "two"), kde_off)
    assert guide.check("f", restored, stick="3-1").status == "done"


def test_descriptors_are_read_safely_when_cut_short_or_looping():
    assert guide.interfaces_from_descriptors(b"") == []
    assert guide.interfaces_from_descriptors(bytes(18) + b"\x00\x04") == []
    truncated = descriptors([STORAGE, KEYBOARD])[:-4]
    assert [i["class"] for i in guide.interfaces_from_descriptors(truncated)] == [0x08]


def test_the_cli_guide_is_short_and_says_once_what_it_leaves_open(sys_root, monkeypatch):
    monkeypatch.setattr(guide, "SYS_ROOT", sys_root)
    monkeypatch.setattr(guide.read_state, "__defaults__", (sys_root, None, False, None))
    result = runner.invoke(build_app(discover()), ["recon", "usb", "found"])
    assert result.exit_code == 0, result.output
    text = " ".join(result.stdout.split())
    assert text.count("CIRCLean") == 1 and text.count("loop-mounts") == 1
    assert "hand it in" not in text.lower() and "owner" not in text.lower()
    assert "Athena never runs these commands" in text
    # Only the step Athena is waiting on shows its commands. The others are one line each.
    assert "echo 0 | sudo tee" in text and "sudo dd if=" not in text
    one = runner.invoke(build_app(discover()), ["recon", "usb", "found", "--step", "e"])
    assert "sudo dd if=/dev/sdX of=found.img" in one.stdout


def test_the_cli_guide_as_json_never_marks_a_command_safe_to_run(sys_root, monkeypatch):
    monkeypatch.setattr(guide.read_state, "__defaults__", (sys_root, None, False, None))
    result = runner.invoke(build_app(discover()), ["recon", "usb", "found", "--json"])
    data = json.loads(result.stdout)
    assert [check["id"] for check in data["checks"]] == [f"recon.found.{k}" for k in "abcdefg"]
    actions = [action for finding in data["findings"] for action in finding["actions"]]
    assert actions and all(
        action["safe_to_run"] is False or not action["needs_root"] for action in actions
    )
    assert all(action["needs_root"] for action in actions if "sudo" in action["argv"][0])
    assert all(
        line.startswith(("Saw:", "Means:", "Do:"))
        for finding in data["findings"]
        for line in finding["detail"].splitlines()
    )


@pytest.mark.parametrize("arguments", [["--step", "z"], ["--step", "ab"], ["--device", "3-1;x"]])
def test_the_cli_refuses_bad_options(arguments):
    result = runner.invoke(build_app(discover()), ["recon", "usb", "found", *arguments])
    assert result.exit_code == 2


async def test_the_page_key_opens_the_guide_and_copying_never_runs_anything(tmp_path, kde_off):
    from textual.app import App

    from athena.tools.recon.guide import FoundGuide

    copied: list[str] = []
    root = make_sys(tmp_path / "sys", blocked=True, stick={"configs": [[STORAGE, KEYBOARD]]})

    class Host(App):
        def on_mount(self):
            self.push_screen(FoundGuide(sys_root=root, copier=copied.append))

    app = Host()
    async with app.run_test(size=(110, 45)) as pilot:
        await pilot.pause(0.3)
        screen = app.screen
        assert isinstance(screen, FoundGuide)
        await pilot.press("1")
        assert copied == [guide._TRUST.format(0)]
        await pilot.press("n")
        await pilot.pause(0.3)
        shown = screen.check_text
        assert "pretending to be something else" in shown
        assert screen.query_one("#guide-next").disabled
        await pilot.press("n")
        assert screen._index == 1  # A stop ends the guide: there's no next step.


async def test_the_recon_page_u_key_opens_the_guide():
    from textual.app import App

    from athena.tools.recon.guide import FoundGuide
    from athena.tools.recon.pane import ReconPane

    class Host(App):
        def compose(self):
            yield ReconPane()

    app = Host()
    async with app.run_test(size=(100, 40)) as pilot:
        app.query_one(ReconPane).focus()
        await pilot.press("u")
        await pilot.pause()
        assert isinstance(app.screen, FoundGuide)
        await pilot.press("escape")
        assert not isinstance(app.screen, FoundGuide)


def test_the_usb_recipes_have_a_readable_name(monkeypatch):
    from pathlib import Path

    import athena.parts.recon
    from athena.core import recipes

    # tests/conftest.py hides parts' recipes from every test, so this one shows recon's again.
    folder = Path(athena.parts.recon.__file__).parent / "recipes"
    monkeypatch.setattr(recipes, "part_recipe_dirs", lambda: [folder])
    assert recipes.section_title("usb") == "USB image"
