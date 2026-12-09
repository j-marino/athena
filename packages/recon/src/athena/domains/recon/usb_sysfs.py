"""Reads USB devices and their interfaces from sysfs, as plain data.

Everything here is a file read under `sys_root` (normally `/sys`), which anyone may read, so no
program runs and nothing needs root. The result is plain JSON data for a snapshot.

A USB device is a list of claims: its ids, its class, and its interfaces, each of which says what
it is (a disk, a keyboard, a network card). The kernel then binds a driver to each interface and
makes devices from them, like `sdb`, `input20` or `usb0`. Both are recorded: what it claims, and
what it turned into.

A blocked device (`authorized` 0) has no interfaces in sysfs, because the kernel never set it up.
Its raw `descriptors` file still lists what it claims, so the interfaces are read from there.

Text the device chose (its manufacturer and product strings) is untrusted. It's kept short and
cleaned of control characters here, and displayed through `sanitize` with no markup. Serial
numbers are never kept, only whether there is one.
"""

import os
import re
from pathlib import Path

from athena.core.sanitize import sanitize

_DEVICE = re.compile(r"^\d+-\d+(\.\d+)*$")
_ROOT_HUB = re.compile(r"^usb\d+$")
_HID_CHILD = re.compile(r"^[0-9A-F]{4}:[0-9A-F]{4}:[0-9A-F]{4}\.[0-9A-F]{4}$")
# A kernel name, like sdb, input20 or usb0. Only names that match are kept, so one can go into a
# suggested command after `shlex.quote` (docs/recon-plan.md, 2.3 rule 7).
KERNEL_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,31}$")
# What an interface can turn into: the folder its devices appear in, and a plain word for it.
_MADE = {
    "block": "disk",
    "net": "network",
    "input": "input",
    "bluetooth": "bluetooth",
    "tty": "serial",
    "sound": "sound",
    "video4linux": "camera",
}
_SKIP = {"power", "physical_location", "firmware_node", "subsystem", "driver", "port"}
MAX_WALK = 400
MAX_STRING = 96
MAX_DESCRIPTORS = 64 * 1024
MAX_REPORT = 4096


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _hex(path: Path) -> str:
    value = _read(path) or ""
    return value.lower() if re.fullmatch(r"[0-9a-fA-F]{2,4}", value) else ""


def _text(path: Path) -> str:
    """A string the device chose, cleaned and cut short. Empty if it has none."""
    value = _read(path)
    if not value:
        return ""
    return " ".join(sanitize(value).split())[:MAX_STRING]


def _flag(path: Path) -> bool | None:
    value = _read(path)
    return None if value is None else value.strip() != "0"


def _driver(folder: Path) -> str:
    try:
        name = os.path.basename(os.readlink(folder / "driver"))
    except OSError:
        return ""
    return name if KERNEL_NAME.match(name) else ""


def _made(folder: Path) -> list[dict]:
    """What this interface turned into, like a disk `sdb`, found by walking its own folder.

    Links aren't followed, so the walk stays inside this interface. It's capped, in case a
    folder is unexpectedly large.
    """
    found = []
    seen = 0
    for root, dirs, _files in os.walk(folder, followlinks=False):
        here = Path(root)
        kept = []
        for name in sorted(dirs):
            if name in _SKIP or name.startswith("ep_") or (here / name).is_symlink():
                continue
            kept.append(name)
            if here.name in _MADE and KERNEL_NAME.match(name) and here != folder:
                if here.name != "input" or name.startswith("input"):
                    found.append({"kind": _MADE[here.name], "name": name})
        dirs[:] = kept
        seen += 1
        if seen > MAX_WALK:
            break
    return sorted(found, key=lambda item: (item["kind"], item["name"]))


def report_usages(data: bytes) -> list[tuple[int, int]]:
    """The (usage page, usage) of each top-level collection in a HID report descriptor.

    This is what a HID interface says it is: (0x01, 0x06) is a keyboard, (0x01, 0x02) a mouse,
    and usage page 0xF1D0 is FIDO, the security-key protocol. Only the parts needed for that are
    parsed: global usage pages, local usages, and the depth of collections.
    """
    found = []
    page = 0
    usages: list[tuple[int, int]] = []
    depth = 0
    index = 0
    while index < len(data):
        prefix = data[index]
        if prefix == 0xFE:  # A long item: skip it whole.
            if index + 1 >= len(data):
                break
            index += 3 + data[index + 1]
            continue
        size = (0, 1, 2, 4)[prefix & 0x03]
        kind = (prefix >> 2) & 0x03
        tag = prefix >> 4
        value = int.from_bytes(data[index + 1 : index + 1 + size], "little")
        index += 1 + size
        if kind == 1 and tag == 0x0:  # Usage Page
            page = value
        elif kind == 2 and tag == 0x0:  # Usage
            usages.append((value >> 16, value & 0xFFFF) if size == 4 else (page, value))
        elif kind == 0 and tag == 0xA:  # Collection
            if depth == 0 and usages:
                found.append(usages[0])
            depth += 1
            usages = []
        elif kind == 0 and tag == 0xC:  # End Collection
            depth = max(0, depth - 1)
        elif kind == 0:  # Input, Output or Feature ends the local items.
            usages = []
    return found


def _hid(folder: Path) -> dict:
    """What a HID interface's report descriptors say it is."""
    usages: list[tuple[int, int]] = []
    read = False
    try:
        children = sorted(child for child in folder.iterdir() if _HID_CHILD.match(child.name))
    except OSError:
        children = []
    for child in children:
        try:
            with open(child / "report_descriptor", "rb") as handle:
                usages += report_usages(handle.read(MAX_REPORT))
            read = True
        except OSError:
            continue
    return {
        "read": read,
        "keyboard": (0x01, 0x06) in usages,
        "mouse": (0x01, 0x02) in usages,
        "fido": any(page == 0xF1D0 for page, _ in usages),
    }


def descriptor_interfaces(data: bytes) -> list[dict]:
    """Interfaces listed in a device's raw descriptors, for a device whose sysfs has none."""
    found: dict[int, dict] = {}
    index = 0
    while index + 1 < len(data):
        length = data[index]
        if length < 2:
            break
        if data[index + 1] == 0x04 and length >= 9 and index + 9 <= len(data):
            number, alternate = data[index + 2], data[index + 3]
            if alternate == 0 and number not in found:
                found[number] = {
                    "name": "",
                    "number": number,
                    "class": f"{data[index + 5]:02x}",
                    "subclass": f"{data[index + 6]:02x}",
                    "protocol": f"{data[index + 7]:02x}",
                    "driver": "",
                    "authorized": None,
                    "made": [],
                }
        index += length
    return [found[number] for number in sorted(found)]


def _interface(folder: Path) -> dict:
    number = _hex(folder / "bInterfaceNumber")
    item = {
        "name": folder.name,
        "number": int(number, 16) if number else -1,
        "class": _hex(folder / "bInterfaceClass"),
        "subclass": _hex(folder / "bInterfaceSubClass"),
        "protocol": _hex(folder / "bInterfaceProtocol"),
        "driver": _driver(folder),
        "authorized": _flag(folder / "authorized"),
        "made": _made(folder),
    }
    if item["class"] == "03":
        item["hid"] = _hid(folder)
    return item


def _parent(name: str) -> str:
    if "." in name:
        return name.rsplit(".", 1)[0]
    return f"usb{name.split('-', 1)[0]}"


def _device(folder: Path, name: str) -> dict:
    interfaces = []
    try:
        children = sorted(child for child in folder.iterdir() if child.name.startswith(f"{name}:"))
    except OSError:
        children = []
    for child in children:
        if child.is_dir():
            interfaces.append(_interface(child))
    source = "sysfs" if interfaces else ""
    if not interfaces:
        try:
            with open(folder / "descriptors", "rb") as handle:
                interfaces = descriptor_interfaces(handle.read(MAX_DESCRIPTORS))
            source = "descriptors" if interfaces else ""
        except OSError:
            pass
    device_class = _hex(folder / "bDeviceClass")
    maxchild = _read(folder / "maxchild") or "0"
    return {
        "name": name,
        "parent": _parent(name),
        "vendor_id": _hex(folder / "idVendor"),
        "product_id": _hex(folder / "idProduct"),
        "bcd_device": _hex(folder / "bcdDevice"),
        "usb_version": (_read(folder / "version") or "").strip()[:8],
        "speed": (_read(folder / "speed") or "")[:8],
        "class": device_class,
        "removable": (_read(folder / "removable") or "")[:16],
        "authorized": _flag(folder / "authorized"),
        "manufacturer": _text(folder / "manufacturer"),
        "product": _text(folder / "product"),
        "has_serial": bool(_read(folder / "serial")),
        "hub": device_class == "09" or (maxchild.isdigit() and int(maxchild) > 0),
        "interfaces": sorted(interfaces, key=lambda item: (item["number"], item["name"])),
        "interfaces_from": source,
    }


def _controller(folder: Path, name: str) -> dict:
    return {
        "name": name,
        "authorized_default": _read(folder / "authorized_default"),
        "interface_authorized_default": _read(folder / "interface_authorized_default"),
    }


def read(sys_root: Path) -> dict:
    """Every USB controller and device under `sys_root`, with each device's interfaces.

    `read` is False, with the reason in `error`, if the USB device list couldn't be listed at
    all. Then nothing about USB is known, and the caller must say so.
    """
    folder = sys_root / "bus" / "usb" / "devices"
    try:
        names = sorted(entry.name for entry in folder.iterdir())
    except OSError as exc:
        return {"read": False, "error": exc.strerror or str(exc), "controllers": [], "devices": []}
    controllers, devices = [], []
    for name in names:
        if _ROOT_HUB.match(name):
            controllers.append(_controller(folder / name, name))
        elif _DEVICE.match(name):
            devices.append(_device(folder / name, name))
    return {"read": True, "error": "", "controllers": controllers, "devices": devices}
