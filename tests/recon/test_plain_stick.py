"""A real, plain USB stick, recorded from this laptop (`fixtures/plain-stick`).

It's a SanDisk Ultra Flair on port 4-2, with one exFAT partition, recorded by
`scripts/record_recon_fixtures.py --usb-only` while it was plugged in and not mounted. Its serial
number was replaced. These tests check what the synthetic trees can't: that a real stick's disk
sits where the walk looks, that nothing calls it odd, and that the guide reads it right.
"""

from pathlib import Path

import pytest

from athena.domains.recon import guide_checks as guide
from athena.domains.recon import hardware, mounts
from athena.safety import probe
from athena.safety.probe import ProbeResult

STICK = Path(__file__).parent / "fixtures" / "plain-stick" / "sys"
ODD = (
    "recon.usb.storage_and_keyboard",
    "recon.usb.name_says_drive",
    "recon.usb.adds_network",
    "recon.usb.unknown_ids",
)
# usb.ids lines for the two devices in the recording, in the real file's format.
IDS = "0781  SanDisk Corp.\n\t5591  Ultra Flair\n8087  Intel Corp.\n\t0029  AX200 Bluetooth\n"
MOUNTED = (
    "36 1 0:32 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p3 rw\n"
    "120 36 8:1 / /run/media/user/My\\040Stick rw,nosuid,nodev shared:70 - exfat /dev/sda1 rw\n"
)


@pytest.fixture(autouse=True)
def quiet_probes(monkeypatch):
    """No program runs. USBGuard isn't installed, and the other probes say nothing."""
    hardware.forget_cache()

    def run(argv, timeout=None):
        assert argv in probe.ALLOWED, argv
        return ProbeResult(argv, failure="missing_program")

    monkeypatch.setattr(probe, "run", run)
    yield
    hardware.forget_cache()


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "KDE")
    folder = tmp_path / "home"
    (folder / ".config").mkdir(parents=True)
    (folder / ".config" / "kded5rc").write_text("[Module-device_automounter]\nautoload=false\n")
    return folder


def _proc(tmp_path: Path, mountinfo: str = "") -> Path:
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True, exist_ok=True)
    (proc / "self" / "mountinfo").write_text(mountinfo)
    return proc


def _collect(tmp_path: Path, home: Path, mountinfo: str = "") -> dict:
    ids = tmp_path / "usb.ids"
    ids.write_text(IDS)
    return hardware.collect(STICK, (ids,), _proc(tmp_path, mountinfo), home / ".config")


def test_the_stick_its_storage_part_and_its_disk_are_found(tmp_path, home):
    data = _collect(tmp_path, home)
    stick = next(d for d in hardware.devices(STICK, ()) if d["name"] == "4-2")
    assert stick["vendor_id"] == "0781" and stick["product_id"] == "5591"
    assert stick["removable"] == "removable" and stick["authorized"] is True
    assert stick["has_serial"] and "serial" not in stick
    [part] = stick["interfaces"]
    assert (part["class"], part["subclass"], part["protocol"]) == ("08", "06", "50")
    assert part["driver"] == "usb-storage"
    # The walk finds the disk at 4-2:1.0/host0/target0:0:0/0:0:0:0/block/sda.
    assert part["made"] == [{"kind": "disk", "name": "sda"}]
    assert data["mounts"]["sda"] == {"read": True, "parts": {"sda": [], "sda1": []}}


def test_its_plain_name_comes_from_usb_ids_and_nothing_calls_it_odd(tmp_path, home):
    findings, checks = hardware.judge(_collect(tmp_path, home))
    rules = {finding.rule: finding for finding in findings}
    assert not set(ODD) & set(rules)
    inventory = rules["recon.usb.attached"]
    assert inventory.title == "2 USB devices: 1 built in, 1 plugged in"
    assert "4-2, SanDisk Corp. Ultra Flair (0781:5591), plugged in: storage" in inventory.detail
    assert "It made a disk (sda). sda: nothing on it is mounted." in inventory.detail
    assert {c.id: c.status for c in checks}["recon.hardware.mounts"] == "ran"


def test_a_mounted_partition_is_named_with_where_it_is(tmp_path, home):
    findings, _ = hardware.judge(_collect(tmp_path, home, MOUNTED))
    inventory = next(f for f in findings if f.rule == "recon.usb.attached")
    assert "sda: sda1 is mounted at /run/media/user/My Stick" in inventory.detail
    # The folder can be named after the stick's own label, so it counts as the stick's text.
    assert inventory.contains_external_text


def test_an_unreadable_mount_list_is_never_called_not_mounted(tmp_path, home):
    data = _collect(tmp_path, home)
    data["mounts"] = {"sda": mounts.disk("sda", {"read": False}, STICK)}
    findings, checks = hardware.judge(data)
    inventory = next(f for f in findings if f.rule == "recon.usb.attached")
    assert "couldn't read whether it's mounted" in inventory.detail
    assert {c.id: c.status for c in checks}["recon.hardware.mounts"] == "failed"


def test_proc_mounts_is_used_when_mountinfo_cant_be_read(tmp_path):
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "mounts").write_text("/dev/sda1 /mnt/stick exfat rw 0 0\n")
    info = mounts.disk("sda", mounts.table(proc), STICK)
    assert mounts.mounted(info) == {"sda1": ["/mnt/stick"]}
    assert mounts.disk("../sda", mounts.table(proc), STICK) == {"read": False, "parts": {}}


def test_the_guide_reads_the_real_stick(tmp_path, home):
    state = guide.read_state(STICK, home, False, _proc(tmp_path))
    stick = guide.with_partitions(state, guide.stick_of(state, "4-2"))
    assert guide.storage_interface(stick) == "4-2:1.0"
    assert stick["disks"] == ["sda"] and stick["partitions"] == ["sda1"]
    assert state["disks"]["sda"]["bytes"] > 50 * 10**9
    # It was plugged in before step a, so it was let in at once: the guide says to unplug it.
    b = guide.check("b", state, "4-2")
    assert b.status == "stop" and "let in at once" in b.lines[0]
    c = guide.check("c", state, "4-2")
    assert c.status == "done" and "Its disk: sda." in c.lines[0]
    d = guide.check("d", state, "4-2")
    assert d.status == "not_yet" and "/sys/class/block/sda1/ro reads 0" in d.lines[-1]
    steps = {step.key: step for step in guide.steps(stick)}
    assert (
        steps["c"].commands[1].text == "echo 1 | sudo tee /sys/bus/usb/devices/4-2:1.0/authorized"
    )
    assert steps["d"].commands[0].text == "sudo blockdev --setro /dev/sda /dev/sda1"
    assert not any("mounted" in line for line in c.lines + d.lines)


def test_without_a_device_the_guide_says_a_stick_is_already_in(tmp_path, home):
    state = guide.read_state(STICK, home, False, _proc(tmp_path))
    assert guide.stick_of(state) is None
    b = guide.check("b", state)
    assert b.status == "not_yet"
    assert "4-2 is already plugged in" in b.lines[0]
    assert "athena recon usb found --device 4-2" in b.lines[0]


def test_a_mounted_found_stick_gets_a_note_with_how_to_unmount(tmp_path, home):
    state = guide.read_state(STICK, home, False, _proc(tmp_path, MOUNTED))
    for step in "bcd":
        lines = guide.check(step, state, "4-2").lines
        note = next(line for line in lines if "is mounted at" in line)
        assert note.startswith("sda1 is mounted at /run/media/user/My Stick.")
        assert note.endswith("udisksctl unmount -b /dev/sda1")
    assert not any("mounted" in line for line in guide.check("a", state, "4-2").lines[:1])


def test_the_serial_was_replaced(recon_fixtures):
    serial = STICK / "bus" / "usb" / "devices" / "4-2" / "serial"
    assert serial.read_text() == "SERIAL-REDACTED\n"
    # Every device's serial in every fixture is a placeholder. Controllers' are PCI addresses.
    for path in recon_fixtures.rglob("serial"):
        if not path.parent.name.startswith("usb"):
            assert path.read_text().strip() in ("SERIAL-REDACTED",) or path.read_text().startswith(
                "SYNTHETIC"
            ), path
