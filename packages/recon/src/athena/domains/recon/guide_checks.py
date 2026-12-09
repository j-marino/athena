"""The found-USB guide: its steps, and Athena's check of each one by reading sysfs (plan 4.3).

Athena never runs the guide's commands and never holds root (decision 56). Each command is
copy-only, and says what it does and how to undo it. Between steps, `read_state` reads sysfs as
the person, and `check` judges what it read. Both are cheap, so the TUI re-reads every second.

A device's name only reaches a command after a strict pattern check (`DISK`, `DEVICE`,
`INTERFACE`) and `shlex.quote`. Text a stick chose, like its product name, never does.

This keeps its own small sysfs reader for now, while phase R1 builds the general one in
`hardware.py`. They should be merged once R1 lands (docs/handoff/recon-r2.md).
"""

import hashlib
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from athena.domains.recon import mounts
from athena.safety import probe

SYS_ROOT = Path("/sys")
DISK = re.compile(r"^sd[a-z]{1,3}$")
PARTITION = re.compile(r"^sd[a-z]{1,3}[0-9]{1,3}$")
DEVICE = re.compile(r"^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}$")
INTERFACE = re.compile(r"^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}:[0-9]{1,3}\.[0-9]{1,3}$")
CONTROLLER = re.compile(r"^usb[0-9]{1,3}$")
MAX_DESCRIPTORS = 64 * 1024
STEPS = "abcdefg"
STORAGE_DRIVERS = {"usb-storage", "uas"}

# What an interface class means, for a stick that should only be storage. These end the guide.
_STOPS = {
    0x03: "an input part (HID), which can type like a keyboard",
    0x02: "a network part (communications)",
    0x0A: "a network data part",
    0xE0: "a wireless part, like Bluetooth or a network over USB",
    0x09: "a hub, which can hide other devices behind it",
}
_OTHER = {
    0x01: "an audio part",
    0x06: "a camera part",
    0x07: "a printer part",
    0x0E: "a video part",
    0xEF: "a mixed part",
    0xFE: "a firmware-update part",
    0xFF: "a part only its maker's software knows",
}

_EVERY = "/sys/bus/usb/devices/usb*"
_TRUST = (
    "echo {} | sudo tee " + f"{_EVERY}/authorized_default {_EVERY}/interface_authorized_default"
)
STOP_TITLE = "Unplug it. This stick is pretending to be something else."
LEFT_OPEN = (
    "What these steps leave open: the kernel still reads the stick's descriptors, partition "
    "table and filesystem label as root when it's plugged in, and an electrical attack can damage "
    "the port. A spare computer, or CIRCLean on a Raspberry Pi, is the safer place for this."
)
INTRO = (
    "These steps copy a found stick to a file, without letting it act as a keyboard or network "
    "card, and without your computer opening its files. Athena never runs these commands and "
    "never has root: you copy each one into a terminal, and Athena checks the result by reading "
    "/sys."
)
NO_LOOP_MOUNT = (
    "Athena never loop-mounts the image. Your desktop lets you do that without a password, but it "
    "hands the stick's filesystem straight back to the kernel and your file manager, which is "
    "what these steps avoid."
)


@dataclass(frozen=True)
class Command:
    text: str
    what: str
    undo: str = ""
    root: bool = True


@dataclass(frozen=True)
class Step:
    key: str
    title: str
    do: str
    commands: tuple[Command, ...]
    checks: str  # What Athena looks at afterwards.


@dataclass
class Result:
    """Athena's check of one step."""

    step: str
    status: str  # done, not_yet, stop, unknown, or none for a step with nothing to check.
    lines: list[str] = field(default_factory=list)
    stick: str = ""  # The device the checks were about, a validated sysfs name.


# ---------------------------------------------------------------------------------------------
# Reading sysfs. Plain file reads, as the person, so nothing here needs root.


def _text(path: Path, limit: int = 256) -> str:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("ascii", "replace").strip()
    except OSError:
        return ""


def _driver(path: Path) -> str:
    try:
        return os.path.basename(os.readlink(path / "driver"))
    except OSError:
        return ""


def interfaces_from_descriptors(raw: bytes) -> list[dict]:
    """Every interface a device offers, in every configuration and alternate setting.

    The kernel reads these descriptors even for a device it doesn't allow, so this works before
    any driver binds. A device can hide a keyboard in a second configuration, so all are read.
    """
    found: list[dict] = []
    at, config = 18, 0
    while at + 2 <= len(raw) and len(found) < 64:
        length, kind = raw[at], raw[at + 1]
        if length < 2:
            break
        if kind == 2 and length >= 9 and at + 6 <= len(raw):
            config = raw[at + 5]
        elif kind == 4 and length >= 9 and at + 9 <= len(raw):
            found.append(
                {
                    "config": config,
                    "number": raw[at + 2],
                    "alt": raw[at + 3],
                    "class": raw[at + 5],
                    "subclass": raw[at + 6],
                    "protocol": raw[at + 7],
                }
            )
        at += length
    return found


def _under(child: str, parent: str) -> bool:
    return child == parent or child.startswith(parent.rstrip("/") + "/")


def _class_members(sys_root: Path, kind: str, pattern: re.Pattern | None = None) -> list:
    folder = sys_root / "class" / kind
    try:
        names = sorted(entry.name for entry in folder.iterdir())
    except OSError:
        return []
    return [
        (name, os.path.realpath(folder / name))
        for name in names
        if pattern is None or pattern.fullmatch(name)
    ]


def read_state(
    sys_root: Path = SYS_ROOT,
    home: Path | None = None,
    gnome: bool = True,
    proc_root: Path | None = None,
) -> dict:
    """What the guide's checks need, as plain data: controllers, devices, disks and settings."""
    mount_table: dict | None = None
    devices_dir = sys_root / "bus" / "usb" / "devices"
    state: dict = {"controllers": [], "devices": [], "disks": {}, "read": True}
    try:
        names = sorted(entry.name for entry in devices_dir.iterdir())
    except OSError:
        state["read"] = False
        names = []
    disks = _class_members(sys_root, "block", DISK)
    partitions = _class_members(sys_root, "block", PARTITION)
    inputs = _class_members(sys_root, "input")
    nets = _class_members(sys_root, "net")
    for name in names:
        path = devices_dir / name
        if CONTROLLER.fullmatch(name):
            state["controllers"].append(
                {
                    "name": name,
                    "authorized_default": _text(path / "authorized_default"),
                    "interface_authorized_default": _text(path / "interface_authorized_default"),
                }
            )
            continue
        if not DEVICE.fullmatch(name):
            continue
        real = os.path.realpath(path)
        try:
            with open(path / "descriptors", "rb") as handle:
                raw = handle.read(MAX_DESCRIPTORS)
        except OSError:
            raw = b""
        bound = []
        for entry in sorted(Path(real).iterdir()) if os.path.isdir(real) else []:
            if INTERFACE.fullmatch(entry.name) and entry.name.startswith(f"{name}:"):
                bound.append(
                    {
                        "name": entry.name,
                        "authorized": _text(entry / "authorized"),
                        "class": _text(entry / "bInterfaceClass"),
                        "driver": _driver(entry),
                    }
                )
        own_disks = [disk for disk, target in disks if _under(target, real)]
        state["devices"].append(
            {
                "name": name,
                "authorized": _text(path / "authorized"),
                "removable": _text(path / "removable"),
                "device_class": _text(path / "bDeviceClass"),
                "descriptors_read": bool(raw),
                "interfaces": interfaces_from_descriptors(raw),
                "bound": bound,
                "disks": own_disks,
                "inputs": sum(1 for _n, target in inputs if _under(target, real)),
                "networks": sum(1 for _n, target in nets if _under(target, real)),
            }
        )
        for disk in own_disks:
            disk_path = sys_root / "class" / "block" / disk
            size = _text(disk_path / "size")
            if mount_table is None:
                mount_table = mounts.table(proc_root or mounts.PROC_ROOT)
            state["disks"][disk] = {
                "mounts": mounts.disk(disk, mount_table, sys_root),
                "ro": _text(disk_path / "ro"),
                "bytes": int(size) * 512 if size.isdigit() else None,
                "partitions": {
                    part: _text(sys_root / "class" / "block" / part / "ro")
                    for part, target in partitions
                    if part.startswith(disk) and _under(target, os.path.realpath(disk_path))
                },
            }
    state["usbguard"] = _usbguard()
    state["automount"] = automount(home or Path.home(), gnome)
    return state


def _usbguard() -> str:
    try:
        result = probe.run(("systemctl", "is-active", "usbguard"))
    except probe.NotAllowed:
        return "unknown"
    if result.failure == "missing_program" or result.exit_code is None:
        return "unknown"
    return "active" if result.stdout.strip() == "active" else "inactive"


def _ini_value(path: Path, section: str, key: str) -> str:
    current = ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[:2000]
    except OSError:
        return ""
    for line in lines:
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
        elif current == section and line.partition("=")[0].strip() == key:
            return line.partition("=")[2].strip().casefold()
    return ""


def automount(home: Path, gnome: bool = True) -> dict:
    """Whether the desktop mounts a new drive by itself: on, off or unknown, and why."""
    config = home / ".config"
    desktop = os.environ.get("XDG_CURRENT_DESKTOP", "").casefold()
    if "kde" in desktop or (config / "kded5rc").exists() or (config / "kded6rc").exists():
        for name in ("kded6rc", "kded5rc"):
            if _ini_value(config / name, "Module-device_automounter", "autoload") == "false":
                return {"state": "off", "why": f"KDE's automounter is turned off in {name}."}
        plugged = _ini_value(config / "kded_device_automounterrc", "General", "AutomountOnPlugin")
        if plugged == "false":
            return {"state": "off", "why": "KDE is set not to mount drives when plugged in."}
        if plugged == "true":
            return {"state": "on", "why": "KDE is set to mount drives when they're plugged in."}
        return {
            "state": "unknown",
            "why": "KDE's automounter is running, and Athena couldn't read whether it mounts "
            "new drives. Check System Settings, Disks & Cameras, Device Auto-Mount.",
        }
    if gnome and "gnome" in desktop:
        try:
            result = probe.run(
                ("gsettings", "get", "org.gnome.desktop.media-handling", "automount")
            )
        except probe.NotAllowed:
            result = None
        value = result.stdout.strip() if result and result.ok else ""
        if value == "false":
            return {"state": "off", "why": "GNOME is set not to mount new drives."}
        if value == "true":
            return {"state": "on", "why": "GNOME mounts new drives by itself."}
    return {
        "state": "unknown",
        "why": "Athena couldn't tell whether your desktop mounts new drives by itself. Check its "
        "settings before step c.",
    }


def image_facts(path: Path) -> dict:
    """An image's size and SHA-256, for step e. Reading it only as bytes, never opening it."""
    try:
        size = path.stat().st_size
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
    except OSError as exc:
        return {"exists": False, "why": exc.strerror or "it couldn't be read"}
    return {"exists": True, "bytes": size, "sha256": digest.hexdigest()}


# ---------------------------------------------------------------------------------------------
# The steps, with validated names put into their commands.


def _q(name: str, pattern: re.Pattern, placeholder: str) -> str:
    return shlex.quote(name) if name and pattern.fullmatch(name) else placeholder


def storage_interface(device: dict) -> str:
    """The sysfs name of a device's storage interface, like 3-1:1.0, if it has exactly one."""
    storage = [i for i in device.get("interfaces", []) if i["class"] == 0x08 and i["alt"] == 0]
    if len(storage) != 1:
        return ""
    name = f"{device['name']}:{storage[0]['config'] or 1}.{storage[0]['number']}"
    return name if INTERFACE.fullmatch(name) else ""


def steps(stick: dict | None = None, image: str = "found.img", guard: bool = False) -> list[Step]:
    """The guide's steps, a to g. Names Athena hasn't seen yet are shown as placeholders."""
    stick = stick or {}
    device = _q(stick.get("name", ""), DEVICE, "DEVICE")
    interface = _q(storage_interface(stick) if stick else "", INTERFACE, "DEVICE:1.0")
    disks = [disk for disk in stick.get("disks", []) if DISK.fullmatch(disk)]
    disk = disks[0] if len(disks) == 1 else "sdX"
    parts = sorted(stick.get("partitions", []))
    dev = f"/dev/{disk}"
    image_q = shlex.quote(image)
    if guard:
        first = (
            Command(
                "systemctl is-active usbguard",
                "USBGuard is running. With ImplicitPolicyTarget=block it blocks a new device "
                "until you allow it, which is all this step needs.",
                root=False,
            ),
        )
        allow = (
            Command(
                "sudo usbguard list-devices --blocked",
                "Lists blocked devices. The number at the start of the stick's line is its ID.",
            ),
            Command(
                "sudo usbguard allow-device ID",
                "Allows the stick, every part of it. Step b found only storage, so that's the "
                "same here. Use the ID from the line above.",
                "sudo usbguard block-device ID",
            ),
        )
        restore: tuple[Command, ...] = ()
    else:
        first = (
            Command(
                _TRUST.format(0),
                "Tells every USB controller to block new devices, and each part of them, until "
                "you allow it. Lasts until you reboot. Already plugged-in devices keep working, "
                "but a USB keyboard or mouse you plug in now won't, until you undo this.",
                _TRUST.format(1),
            ),
        )
        allow = (
            Command(
                f"echo 1 | sudo tee /sys/bus/usb/devices/{device}/authorized",
                "Lets the stick connect, but none of its parts yet: they stay blocked, because "
                "step a blocked parts too.",
                f"echo 0 | sudo tee /sys/bus/usb/devices/{device}/authorized",
            ),
            Command(
                f"echo 1 | sudo tee /sys/bus/usb/devices/{interface}/authorized",
                "Allows only its storage part. The kernel then reads its partition table.",
                f"echo 0 | sudo tee /sys/bus/usb/devices/{interface}/authorized",
            ),
        )
        restore = (
            Command(
                _TRUST.format(1),
                "Puts the controllers back to Linux's default: trust a device when plugged in.",
                _TRUST.format(0),
            ),
        )
    read_only = " ".join(f"/dev/{part}" for part in parts if PARTITION.fullmatch(part))
    return [
        Step(
            "a",
            "Before plugging in",
            "Block new USB devices, so the stick can't act before you've looked at it. Your "
            "desktop must not mount drives by itself either.",
            first,
            "Every controller blocks new devices, or USBGuard is running. Auto-mount is off.",
        ),
        Step(
            "b",
            "Plug it in",
            "Plug the stick in. Don't open anything.",
            (),
            "A new device is waiting, blocked. Athena lists the parts it says it has. A keyboard, "
            "network or wireless part ends the guide here.",
        ),
        Step(
            "c",
            "Allow storage only",
            "Allow the stick's storage part, and nothing else.",
            allow,
            "Only the storage part has a driver. No keyboard or network card came with it.",
        ),
        Step(
            "d",
            "Make it read-only",
            "Stop anything on your computer from writing to the stick.",
            (
                Command(
                    f"sudo blockdev --setro {dev}{' ' + read_only if read_only else ''}",
                    "Marks the stick, and each partition on it, read-only until it's unplugged.",
                    f"sudo blockdev --setrw {dev}{' ' + read_only if read_only else ''}",
                ),
            ),
            f"/sys/class/block/{disk}/ro reads 1, and so does each partition's.",
        ),
        Step(
            "e",
            "Copy it to a file",
            "Copy the whole stick to a file, then make the file yours. If it has bad blocks, use "
            f"ddrescue instead: sudo ddrescue {dev} {image_q} found.map",
            (
                Command(
                    f"sudo dd if={dev} of={image_q} bs=4M conv=noerror,sync status=progress",
                    "Reads every byte of the stick into a file. It only reads the stick.",
                    f"rm {image_q}",
                ),
                Command(
                    f'sudo chown "$USER": {image_q}',
                    "Makes the file yours, so Athena can read it without root.",
                ),
            ),
            "The image's size matches the stick's. Its SHA-256, to note down.",
        ),
        Step(
            "f",
            "Unplug it",
            "Power the stick off, or just pull it out. Then put USB trust back as it was.",
            (
                Command(
                    f"udisksctl power-off -b {dev}",
                    "Powers the stick off, so it's safe to pull out. Your desktop allows this "
                    "without a password.",
                    root=False,
                ),
                *restore,
            ),
            "The stick is gone. Trust settings are back as they were, or Athena says they aren't.",
        ),
        Step(
            "g",
            "Read the image",
            "Read the copy in the sandbox. " + NO_LOOP_MOUNT,
            (
                Command(
                    f"athena recon usb image {image_q}",
                    "Lists what's on it, with the deleted and hidden files, and warns about "
                    "anything made to run. It reads the image as data, in the sandbox.",
                    root=False,
                ),
            ),
            "That command's own findings.",
        ),
    ]


# ---------------------------------------------------------------------------------------------
# Judging. Pure: the state read above in, a result out.


def _blocked(value: str) -> bool:
    # 0 blocks every new device. 2 allows only devices wired inside the computer.
    return value in ("0", "2")


def _what(interface: dict) -> str:
    cls = interface["class"]
    if cls in _STOPS:
        return _STOPS[cls]
    if cls == 0x08:
        return "storage"
    return _OTHER.get(cls, f"a part of class {cls:02x}")


def stick_of(state: dict, wanted: str = "", baseline: set[str] | None = None) -> dict | None:
    """The device the guide is about: the one named, or the one waiting, blocked."""
    devices = state.get("devices", [])
    if wanted:
        return next((d for d in devices if d["name"] == wanted and DEVICE.fullmatch(wanted)), None)
    waiting = [d for d in devices if d["authorized"] == "0"]
    if len(waiting) == 1:
        return waiting[0]
    if baseline is not None:
        new = [d for d in devices if d["name"] not in baseline]
        if len(new) == 1:
            return new[0]
    # After step c, the stick is the one device that's connected but has blocked parts.
    partly = [d for d in devices if any(b["authorized"] == "0" for b in d["bound"])]
    return partly[0] if len(partly) == 1 else None


def with_partitions(state: dict, device: dict | None) -> dict | None:
    """A device with the names of its disks' partitions, for the commands in step d."""
    if device is None:
        return None
    disks = state.get("disks", {})
    parts = [part for disk in device["disks"] for part in disks.get(disk, {}).get("partitions", {})]
    return {**device, "partitions": parts}


def check(
    step: str,
    state: dict,
    stick: str = "",
    baseline: set[str] | None = None,
    image: dict | None = None,
    before: list[dict] | None = None,
) -> Result:
    """Athena's check of one step, from what read_state saw."""
    if not state.get("read"):
        return Result(step, "unknown", ["Couldn't read /sys/bus/usb/devices, so nothing is known."])
    result = {
        "a": _check_a,
        "b": _check_b,
        "c": _check_c,
        "d": _check_d,
        "e": _check_e,
        "f": _check_f,
        "g": _check_g,
    }[step](state, stick, baseline, image, before)
    if step in "bcde":
        result.lines += mounted_note(state, result.stick)
    return result


def mounted_note(state: dict, stick: str) -> list[str]:
    """A warning when the stick's files are already open on this computer, with how to close them.

    The partition's name in the command is a checked kernel name. The mount point is only shown,
    since it can hold the stick's own label.
    """
    device = next((d for d in state.get("devices", []) if d["name"] == stick), None)
    if not stick or device is None:
        return []
    lines = []
    for disk in device["disks"]:
        info = state.get("disks", {}).get(disk, {}).get("mounts", {})
        if not info.get("read"):
            lines.append(f"Couldn't read whether {disk} is mounted.")
            continue
        for part, points in mounts.mounted(info).items():
            lines.append(
                f"{part} is mounted at {', '.join(points)}. Your computer has already opened the "
                "stick's files, which these steps are meant to avoid. Close any window showing "
                f"them, then unmount it: udisksctl unmount -b /dev/{shlex.quote(part)}"
            )
    return lines


def _check_a(state, _stick, _baseline, _image, _before) -> Result:
    lines = []
    controllers = state["controllers"]
    guard = state["usbguard"] == "active"
    if not controllers and not guard:
        return Result("a", "unknown", ["No USB controllers were found in /sys."])
    trusting = [
        c["name"]
        for c in controllers
        if not _blocked(c["authorized_default"])
        or c["interface_authorized_default"] not in ("0", "")
    ]
    if guard:
        lines.append(
            "USBGuard is running. Athena can't read its policy without root, so step b checks "
            "that it really blocks the stick."
        )
    elif trusting:
        lines.append(
            f"{len(trusting)} of {len(controllers)} controllers still trust a device the moment "
            f"it's plugged in: {', '.join(trusting)}."
        )
    else:
        lines.append(f"All {len(controllers)} controllers block new devices and their parts.")
    mount = state["automount"]
    lines.append(f"Auto-mount: {mount['state']}. {mount['why']}")
    if mount["state"] == "on":
        lines.append("Turn auto-mount off first, or your desktop will mount the stick at step c.")
        return Result("a", "not_yet", lines)
    if trusting and not guard:
        return Result("a", "not_yet", lines)
    return Result("a", "done", lines)


def _check_b(state, stick, baseline, _image, _before) -> Result:
    waiting = [d for d in state["devices"] if d["authorized"] == "0"]
    device = stick_of(state, stick, baseline)
    if device is None:
        if len(waiting) > 1:
            names = ", ".join(d["name"] for d in waiting)
            return Result(
                "b", "unknown", [f"More than one device is waiting ({names}). Unplug the others."]
            )
        already = [
            d["name"]
            for d in state["devices"]
            if d["disks"] and d["authorized"] != "0" and d["removable"] != "fixed"
        ]
        lines = ["No new device is waiting yet. Plug the stick in."]
        if len(already) == 1:
            lines = [
                f"No device is waiting, but {already[0]} is already plugged in with a disk. If "
                "it's the stick, it was let in at once. Unplug it, finish step a, and plug it in "
                "again. To have Athena follow it as it is: "
                f"athena recon usb found --device {already[0]}"
            ]
        return Result("b", "not_yet", lines)
    if device["authorized"] != "0" and not any(b["authorized"] == "0" for b in device["bound"]):
        return Result(
            "b",
            "stop",
            [
                f"{device['name']} was let in at once, because new devices aren't blocked. "
                "Unplug it now, and do step a first."
            ],
            device["name"],
        )
    if not device["descriptors_read"]:
        return Result(
            "b", "unknown", [f"Couldn't read what {device['name']} says it is."], device["name"]
        )
    parts = device["interfaces"]
    lines = [f"Device {device['name']} is waiting, blocked. It says it has:"]
    lines += sorted({f"  {_what(i)} (class {i['class']:02x})" for i in parts}) or ["  no parts"]
    hub = device["device_class"] == "09"
    stops = sorted({_what(i) for i in parts if i["class"] in _STOPS})
    if hub and _STOPS[0x09] not in stops:
        stops.append(_STOPS[0x09])
    if stops:
        lines.append(f"It has {', and '.join(stops)}. A USB stick has none of these.")
        return Result("b", "stop", [STOP_TITLE, *lines], device["name"])
    if not any(i["class"] == 0x08 for i in parts):
        lines.append("It has no storage part at all, so it isn't a USB stick.")
        return Result("b", "stop", [STOP_TITLE, *lines], device["name"])
    if not storage_interface(device):
        lines.append("It has more than one storage part. Athena can't tell which to allow.")
        return Result("b", "unknown", lines, device["name"])
    others = sorted({_what(i) for i in parts if i["class"] != 0x08})
    if others:
        lines.append(f"Step c leaves {', '.join(others)} blocked.")
    return Result("b", "done", lines, device["name"])


def _check_c(state, stick, baseline, _image, _before) -> Result:
    device = stick_of(state, stick, baseline)
    if device is None:
        return Result("c", "not_yet", ["Athena can't see the stick. Do step b first."])
    name = device["name"]
    lines = []
    bound = device["bound"]
    if device["authorized"] == "0" or not bound:
        return Result("c", "not_yet", [f"{name} is still blocked."], name)
    extra = [b for b in bound if b["driver"] and b["driver"] not in STORAGE_DRIVERS]
    if extra or device["inputs"] or device["networks"]:
        lines.append(STOP_TITLE)
        lines += [f"  {b['name']} was taken by the {b['driver']} driver." for b in extra]
        if device["inputs"]:
            lines.append(f"  It added {device['inputs']} input device(s), which can type.")
        if device["networks"]:
            lines.append(f"  It added {device['networks']} network card(s).")
        return Result("c", "stop", lines, name)
    storage = [b for b in bound if b["driver"] in STORAGE_DRIVERS]
    if not storage:
        return Result("c", "not_yet", [f"{name} is connected, but its storage isn't allowed yet."])
    for b in bound:
        lines.append(f"  {b['name']}: {b['driver'] or 'no driver, still blocked'}")
    disks = ", ".join(device["disks"]) or "none yet"
    lines.insert(0, f"Only the storage part has a driver. Its disk: {disks}.")
    return Result("c", "done", lines, name)


def _check_d(state, stick, baseline, _image, _before) -> Result:
    device = stick_of(state, stick, baseline)
    if device is None or not device["disks"]:
        return Result("d", "not_yet", ["No disk from the stick yet. Do step c first."])
    lines, done = [], True
    for disk in device["disks"]:
        facts = state["disks"].get(disk, {})
        for name, value in [(disk, facts.get("ro", "")), *facts.get("partitions", {}).items()]:
            lines.append(f"  /sys/class/block/{name}/ro reads {value or 'nothing'}")
            done = done and value == "1"
    lines.insert(0, "It's read-only." if done else "It isn't read-only yet.")
    return Result("d", "done" if done else "not_yet", lines, device["name"])


def _check_e(state, stick, baseline, image, _before) -> Result:
    if not image or not image.get("exists"):
        why = (image or {}).get("why", "Athena hasn't looked for it")
        return Result("e", "not_yet", [f"No image yet: {why}."])
    lines = [f"The image is {image['bytes']:,} bytes.", f"SHA-256: {image['sha256']}"]
    device = stick_of(state, stick, baseline)
    sizes = [state["disks"].get(d, {}).get("bytes") for d in (device or {}).get("disks", [])]
    if sizes and sizes[0]:
        if sizes[0] == image["bytes"]:
            lines.insert(1, "That's the same size as the stick.")
            return Result("e", "done", lines, device["name"])
        lines.insert(1, f"The stick is {sizes[0]:,} bytes, so the copy isn't complete.")
        return Result("e", "not_yet", lines, device["name"])
    lines.insert(1, "The stick isn't connected, so its size can't be compared.")
    return Result("e", "unknown", lines)


def _check_f(state, stick, baseline, _image, before) -> Result:
    present = stick and any(d["name"] == stick for d in state["devices"])
    if not stick:
        lines = ["Athena isn't following a stick yet, so this has nothing to check."]
        status = "none"
    else:
        lines = ["The stick is still connected." if present else "The stick is gone."]
        status = "not_yet" if present else "done"
    if state["usbguard"] == "active":
        lines.append("USBGuard is running, so the controllers were never changed.")
        return Result("f", status, lines, stick)
    wanted = {c["name"]: c for c in before or []}
    changed = []
    for controller in state["controllers"]:
        old = wanted.get(controller["name"])
        target = old["authorized_default"] if old else "1"
        if controller["authorized_default"] != target:
            changed.append(f"{controller['name']} reads {controller['authorized_default']}")
    if changed:
        lines.append(f"Trust settings aren't back as they were: {', '.join(changed)}.")
        status = "not_yet"
    else:
        lines.append("Trust settings are back as they were.")
    return Result("f", status, lines, stick)


def _check_g(_state, _stick, _baseline, _image, _before) -> Result:
    return Result("g", "none", ["Nothing to check here: that command's findings are the check."])
