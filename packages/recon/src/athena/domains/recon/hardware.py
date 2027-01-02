"""Hardware: USB devices and other ports, and how the machine treats a new one.

`collect` reads sysfs under `sys_root` directly (`usb_sysfs.read`), names devices from `usb.ids`
(`usb_ids`), reads `/proc/bus/input/devices` and the desktop's automount settings, and runs the
fixed probes for USBGuard, Thunderbolt, the default route and the journal's USB lines. `judge` is
pure. Tests point `sys_root` at `tests/recon/fixtures/sys`, or at a synthetic tree.

Text a device chose, like its product name, is untrusted: it's cleaned when read, goes through
`sanitize` before display, and never goes into a command. Only kernel names that match
`usb_sysfs.KERNEL_NAME`, and ids that are four hex digits, ever reach a suggested command.

The Recon page re-reads this section every `REFRESH_SECONDS` (decision 61). Reading sysfs costs
almost nothing, but the probes start programs, so their answers are reused for `PROBE_SECONDS`,
unless the list of attached devices changed. Then everything is read again at once, so a stick
plugged in shows with its routes and journal lines.

`devices()` is the public way to get the device list, with each device's parts and `authorized`
flags. The found-stick guide (phase R2) uses it.
"""

import os
import re
import time
from dataclasses import asdict
from pathlib import Path

from athena.contract import Action, Check, Finding, argv
from athena.core import distro
from athena.core.parsing import json_or
from athena.domains.recon import mounts, section, usb_ids, usb_rules, usb_sysfs
from athena.safety import probe

NAME = "hardware"
TITLE = "Hardware"
SYS_ROOT = Path("/sys")
PROC_ROOT = Path("/proc")
REFRESH_SECONDS = 2
PROBE_SECONDS = 10

USBGUARD_ACTIVE = ("systemctl", "is-active", "usbguard")
USBGUARD_ENABLED = ("systemctl", "is-enabled", "usbguard")
BOLTCTL = ("boltctl", "list")
ROUTES = ("ip", "-j", "route", "show", "default")
JOURNAL = next(argv for argv in probe.RECON if argv[0] == "journalctl")
_GSETTINGS = "org.gnome.desktop.media-handling"
GSETTINGS = {
    key: ("gsettings", "get", _GSETTINGS, key)
    for key in ("automount", "automount-open", "autorun-never")
}
_PLUG = re.compile(
    r"usb (\d+-[\d.]+): New USB device found, idVendor=([0-9a-f]{4}), idProduct=([0-9a-f]{4})"
)
_UUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_USB_INTERFACE = re.compile(r"/(\d+-[\d.]+):\d+\.\d+(/|$)")

_cache: dict = {"key": None, "when": 0.0, "sources": {}}


def forget_cache() -> None:
    """Drop reused probe answers, so the next `collect` runs every probe again."""
    _cache.update(key=None, when=0.0, sources={})


# ---- Reading ---------------------------------------------------------------------------------


def _name_devices(usb: dict, ids_paths: tuple[Path, ...]) -> dict:
    """Add usb.ids names to each device, and say whether the list was read."""
    path = usb_ids.find(ids_paths)
    if path is None:
        return {"read": False, "path": "", "error": "missing"}
    wanted = frozenset(
        (device["vendor_id"], device["product_id"])
        for device in usb["devices"]
        if device["vendor_id"] and device["product_id"]
    )
    try:
        named = usb_ids.names(path, wanted)
    except OSError as exc:
        return {"read": False, "path": str(path), "error": exc.strerror or str(exc)}
    for device in usb["devices"]:
        found = named.get(f"{device['vendor_id']}:{device['product_id']}")
        if found is not None:
            device["vendor_name"] = found["vendor"]
            device["product_name"] = found["product"]
            device["ids_known"] = bool(found["product"])
    return {"read": True, "path": str(path), "error": ""}


def devices(sys_root: Path = SYS_ROOT, ids_paths: tuple[Path, ...] = usb_ids.PATHS) -> list[dict]:
    """Every attached USB device, not counting the controllers' own root hubs.

    Each is a plain dict: `name` (like "3-4"), `vendor_id`, `product_id`, `authorized` (True,
    False, or None if unreadable), `removable` ("fixed" means built in), `product` and
    `manufacturer` (untrusted, already cleaned), `vendor_name` and `product_name` (from usb.ids, if
    listed), and `interfaces`. Each interface has `name`, `class`, `subclass`, `protocol`,
    `driver`, `authorized`, and `made`: what the kernel turned it into, like
    `{"kind": "disk", "name": "sdb"}`, with names checked against `usb_sysfs.KERNEL_NAME`.
    `interfaces_from` is "sysfs", "descriptors" (for a blocked device), or "" if none were read.

    Returns an empty list if sysfs couldn't be read: use `collect` to tell that apart from "none".
    """
    usb = usb_sysfs.read(sys_root)
    _name_devices(usb, ids_paths)
    return usb["devices"]


def _source(argv: tuple[str, ...]) -> dict:
    return asdict(probe.run(argv))


def _probes(wanted: list[tuple[str, tuple[str, ...]]], key: tuple) -> dict[str, dict]:
    """Run the probes, or reuse their answers if nothing was plugged or unplugged since."""
    now = time.monotonic()
    if _cache["key"] != key or now - _cache["when"] > PROBE_SECONDS:
        _cache.update(key=key, when=now, sources={})
    sources = _cache["sources"]
    for name, command in wanted:
        if name not in sources:
            sources[name] = _source(command)
    return {name: sources[name] for name, _ in wanted}


def _ini(text: str) -> dict[str, dict[str, str]]:
    """A KDE config file's groups and keys. Lines that aren't either are ignored."""
    groups: dict[str, dict[str, str]] = {}
    current = groups.setdefault("", {})
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = groups.setdefault(line[1:-1], {})
        elif "=" in line:
            key, value = line.split("=", 1)
            current[key.strip()] = value.strip()
    return groups


def _kde(config_home: Path) -> dict:
    """KDE's automounter: whether its module loads, and its own settings, if they're written."""
    found: dict = {"kded_file": "", "autoload": None, "settings": {}}
    for file in ("kded6rc", "kded5rc"):
        try:
            groups = _ini((config_home / file).read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        found["kded_file"] = file
        found["autoload"] = groups.get("Module-device_automounter", {}).get("autoload")
        break
    try:
        text = (config_home / "kded_device_automounterrc").read_text(errors="replace")
    except OSError:
        text = ""
    general = _ini(text).get("General", {})
    keys = ("AutomountEnabled", "AutomountOnLogin", "AutomountOnPlugin")
    found["settings"] = {key: general[key] for key in keys if key in general}
    return found


def _desktop(config_home: Path) -> dict:
    names = [name for name in os.environ.get("XDG_CURRENT_DESKTOP", "").split(":") if name]
    upper = [name.upper() for name in names]
    kind = "kde" if "KDE" in upper else "gnome" if "GNOME" in upper else ""
    data: dict = {"names": names[:4], "kind": kind}
    if kind == "kde":
        data["kde"] = _kde(config_home)
    return data


def _inputs(proc_root: Path) -> dict:
    """Keyboards and other input devices, from /proc/bus/input/devices. Names aren't kept."""
    try:
        text = (proc_root / "bus" / "input" / "devices").read_text(errors="replace")
    except OSError as exc:
        return {"read": False, "error": exc.strerror or str(exc), "devices": []}
    found = []
    for block in text.split("\n\n"):
        bus, handlers, sysfs = "", "", ""
        for line in block.splitlines():
            if line.startswith("I:"):
                match = re.search(r"Bus=([0-9a-fA-F]{4})", line)
                bus = match.group(1).lower() if match else ""
            elif line.startswith("H: Handlers="):
                handlers = line.split("=", 1)[1]
            elif line.startswith("S: Sysfs="):
                sysfs = line.split("=", 1)[1]
        if not bus:
            continue
        usb = _USB_INTERFACE.search(sysfs)
        found.append(
            {
                "bus": bus,
                "keyboard": "kbd" in handlers.split(),
                "usb_device": usb.group(1) if usb and bus == "0003" else "",
            }
        )
    return {"read": True, "error": "", "devices": found}


def _list(folder: Path, prefix: str = "") -> list[str] | None:
    try:
        return sorted(entry.name for entry in folder.iterdir() if entry.name.startswith(prefix))
    except FileNotFoundError:
        return []
    except OSError:
        return None


def collect(
    sys_root: Path = SYS_ROOT,
    ids_paths: tuple[Path, ...] = usb_ids.PATHS,
    proc_root: Path = PROC_ROOT,
    config_home: Path | None = None,
) -> dict:
    """Read what's attached and how new devices are treated. Plain JSON data, no serials."""
    if config_home is None:
        config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    usb = usb_sysfs.read(sys_root)
    names = _name_devices(usb, ids_paths)
    desktop = _desktop(config_home)
    wanted = [
        ("usbguard_active", USBGUARD_ACTIVE),
        ("usbguard_enabled", USBGUARD_ENABLED),
        ("boltctl", BOLTCTL),
        ("journal", JOURNAL),
        ("routes", ROUTES),
    ]
    if desktop["kind"] == "gnome":
        wanted += [(f"gsettings_{key}", argv) for key, argv in GSETTINGS.items()]
    key = (
        str(sys_root),
        tuple((device["name"], device["authorized"]) for device in usb["devices"]),
    )
    return {
        "usb": usb,
        "ids": names,
        "thunderbolt": {"domains": _list(sys_root / "bus" / "thunderbolt" / "devices", "domain")},
        "iommu": {"units": _list(sys_root / "class" / "iommu")},
        "input": _inputs(proc_root),
        "mounts": _mounts(usb, sys_root, proc_root),
        "desktop": desktop,
        "probes": _probes(wanted, key),
    }


def _mounts(usb: dict, sys_root: Path, proc_root: Path) -> dict[str, dict]:
    """Where each USB disk's partitions are mounted, read from the kernel's mount list."""
    disks = [
        item["name"]
        for device in usb["devices"]
        for item in usb_rules.made(device)
        if item["kind"] == "disk" and mounts.PART.fullmatch(item["name"])
    ]
    if not disks:
        return {}
    found = mounts.table(proc_root)
    return {disk: mounts.disk(disk, found, sys_root) for disk in disks}


# ---- Judging ---------------------------------------------------------------------------------


def _ok(source: dict | None) -> bool:
    return bool(source) and not source.get("failure")


def _answered(source: dict | None) -> bool:
    """The program ran and gave an answer, even with a non-zero exit, like systemctl does."""
    return (
        bool(source)
        and source.get("failure") in ("", "failed")
        and source.get("exit_code") is not None
    )


def _why(source: dict | None, program: str) -> str:
    failure = (source or {}).get("failure", "")
    if failure == "missing_program":
        return f"{program} isn't installed"
    if failure == "timeout":
        return f"{program} took too long and was stopped"
    if not source:
        return f"{program} wasn't run"
    return f"{program} failed (exit code {source.get('exit_code')})"


def _count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def _check(part: str, status: str, reason: str = "") -> Check:
    return Check(section.check_id(NAME, part), status, reason)


def _default_devices(probes: dict) -> set[str] | None:
    source = probes.get("routes")
    if not _ok(source):
        return None
    routes = json_or(source.get("stdout", ""), None)
    if not isinstance(routes, list):
        return None
    return {route["dev"] for route in routes if isinstance(route, dict) and route.get("dev")}


def plug_events(text: str) -> list[dict]:
    """Devices the kernel saw connect this boot, from its "New USB device found" lines."""
    found = []
    for match in _PLUG.finditer(text):
        found.append(
            {"name": match.group(1), "vendor_id": match.group(2), "product_id": match.group(3)}
        )
    return found


def _inventory(
    usb: dict, inputs: dict, events: list[dict] | None, mounted: dict | None = None
) -> Finding:
    devices = usb["devices"]
    plugged = [device for device in devices if not usb_rules.built_in(device)]
    if not devices:
        title = "No USB devices attached"
    else:
        count = _count(len(devices), "USB device")
        title = f"{count}: {len(devices) - len(plugged)} built in, {len(plugged)} plugged in"
    lines = []
    for device in devices:
        line = f"  - {usb_rules.label(device)}, {usb_rules.where(device)}: {usb_rules.kind(device)}"
        drivers = sorted({part["driver"] for part in device["interfaces"] if part.get("driver")})
        if drivers:
            line += f", run by {', '.join(drivers)}"
        turned = usb_rules.made_text(device)
        if turned:
            line += f". It made {turned}"
        for item in usb_rules.made(device):
            if item["kind"] == "disk" and item["name"] in (mounted or {}):
                line += f". {item['name']}: {mounts.text(mounted[item['name']])}"
        if device.get("authorized") is False:
            line += ". Blocked (authorized is 0)"
        lines.append(line + ".")
    saw = f"Saw: {_count(len(usb['controllers']), 'USB controller')}"
    saw += (
        f" and {_count(len(devices), 'device')} on them." if devices else ", and nothing on them."
    )
    if lines:
        saw += "\n" + "\n".join(lines)
    if inputs.get("read"):
        usb_keyboards = [
            item for item in inputs["devices"] if item["keyboard"] and item["bus"] == "0003"
        ]
        saw += (
            f"\n  {len(inputs['devices'])} input devices in all, "
            f"{len(usb_keyboards)} of them keyboards on USB."
        )
    if events is not None:
        current = {
            (device["name"], device["vendor_id"], device["product_id"]) for device in devices
        }
        gone = [
            event
            for event in events
            if (event["name"], event["vendor_id"], event["product_id"]) not in current
        ]
        saw += f"\n  The kernel saw {_count(len(events), 'USB device')} connect this boot"
        saw += (
            f", and {len(gone)} of them {'is' if len(gone) == 1 else 'are'} gone now."
            if gone
            else "."
        )
    return section.finding(
        "recon.usb.attached",
        "usb:inventory",
        "info",
        "certain",
        "Read from sysfs, which lists every USB device the kernel set up.",
        title,
        f"{saw}\n"
        "Means: Each device says what it is through its parts: a disk, a keyboard, a network "
        "card and so on. Those are claims, and the rules below look for ones that don't fit. "
        '"Built in" means wired inside the computer, like a laptop\'s Bluetooth.\n'
        "Do: Nothing, if you know every device. To see them as a tree yourself:",
        Action("tree", "See the USB devices as a tree", ("lsusb", "-t")),
        # A mount point can hold the stick's own label, so it counts as text a device chose.
        external=any(device.get("product") or device.get("manufacturer") for device in devices)
        or any(mounts.mounted(info) for info in (mounted or {}).values()),
    )


def _trust(usb: dict) -> tuple[list[Finding], list[Check]]:
    controllers = usb["controllers"]
    if not controllers:
        return [], [_check("trust_at_plug", "skipped", "No USB controllers are listed in sysfs.")]
    unread = [item["name"] for item in controllers if item["authorized_default"] is None]
    trusting = [item["name"] for item in controllers if item["authorized_default"] == "1"]
    checks = [
        _check("trust_at_plug", "ran")
        if not unread
        else _check(
            "trust_at_plug",
            "failed",
            f"Couldn't read authorized_default for {', '.join(unread)}. To see it yourself: "
            "grep . /sys/bus/usb/devices/usb*/authorized_default",
        )
    ]
    if not trusting:
        return [], checks
    files = tuple(f"/sys/bus/usb/devices/{name}/authorized_default" for name in trusting)
    every = len(trusting) == len(controllers)
    return [
        section.finding(
            "recon.usb.trust_on_plug",
            "usb:authorized_default",
            "info",
            "certain",
            "Read from each USB controller's authorized_default in sysfs.",
            "New USB devices are trusted the moment they're plugged in",
            f"Saw: {'Every' if every else f'{len(trusting)} of the {len(controllers)}'} USB "
            f"controller{'' if every or len(trusting) == 1 else 's'} here "
            f"{'has' if every or len(trusting) == 1 else 'have'} authorized_default set to 1 "
            f"({', '.join(trusting)}).\n"
            "Means: Any USB device is trusted the moment it's plugged in, so a keyboard starts "
            "typing and a disk is read at once. That's Linux's normal default. USBGuard can "
            "change it, so new devices wait until you allow them.\n"
            "Do: Nothing has to change. If you plug in devices you don't trust, see the USBGuard "
            "steps. To see these values yourself:",
            Action("see", "See each controller's setting", ("grep", ".", *files)),
        )
    ], checks


POLICY = """\
# Refuse a drive that also types, or adds a network card. The first rule that matches wins.
reject with-interface all-of { 08:*:* 03:00:* }
reject with-interface all-of { 08:*:* 03:01:* }
reject with-interface all-of { 08:*:* e0:*:* }
reject with-interface all-of { 08:*:* 02:*:* }
# Then the rules generate-policy wrote for the devices you have now."""


def _guard(probes: dict) -> tuple[list[Finding], list[Check]]:
    active, enabled = probes.get("usbguard_active"), probes.get("usbguard_enabled")
    if not (_answered(active) and _answered(enabled)):
        reason = _why(active if not _answered(active) else enabled, "systemctl")
        return [], [
            _check(
                "usbguard",
                "skipped",
                f"Couldn't ask whether USBGuard runs: {reason}. To check yourself: "
                "systemctl status usbguard",
            )
        ]
    state = active.get("stdout", "").strip()
    installed = enabled.get("stdout", "").strip() not in ("", "not-found")
    if state == "active":
        return [], [
            _check("usbguard", "ran"),
            _check(
                "usbguard_rules",
                "skipped",
                "USBGuard is on, but its rules can only be read by root. To see them: "
                "sudo usbguard list-rules",
            ),
        ]
    actions = []
    # Step 1 is offered only where Athena knows the install command; otherwise its text says so.
    install = distro.command("install", "usbguard")
    if not installed and install:
        actions.append(
            Action(
                "install",
                "1. Install USBGuard",
                install,
                "system_change",
                needs_root=True,
                needs_network=True,
                undo=distro.command("remove", "usbguard"),
            )
        )
    actions += [
        Action(
            "policy",
            "2. Write a policy that allows what's plugged in now, then read it",
            ("sh", "-c", "sudo usbguard generate-policy > rules.conf"),
            "user_change",
            needs_root=True,
        ),
        Action("read", "3. Read it before you install it", ("less", "rules.conf")),
        Action(
            "settings",
            "4. Check new devices are blocked until you allow them",
            argv(
                "sudo grep -E '^(ImplicitPolicyTarget|PresentDevicePolicy)=' "
                "/etc/usbguard/usbguard-daemon.conf"
            ),
            needs_root=True,
        ),
        Action(
            "place",
            "5. Install the policy",
            ("sudo", "install", "-m", "0600", "rules.conf", "/etc/usbguard/rules.conf"),
            "system_change",
            needs_root=True,
        ),
        Action(
            "start",
            "6. Turn USBGuard on",
            ("sudo", "systemctl", "enable", "--now", "usbguard"),
            "system_change",
            needs_root=True,
            undo=("sudo", "systemctl", "disable", "--now", "usbguard"),
        ),
    ]
    saw = (
        "USBGuard isn't installed."
        if not installed
        else f"USBGuard is installed but {state or 'not running'}."
    )
    return [
        section.finding(
            "recon.usb.guard_off",
            "usb:usbguard",
            "info",
            "certain",
            "From systemctl is-active and is-enabled for usbguard.",
            "USBGuard isn't on",
            f"Saw: {saw}\n"
            "Means: Nothing decides which USB devices may connect, so every one is allowed. "
            "USBGuard lets you allow the devices you own and block the rest, including a "
            '"stick" that also has a keyboard part.\n'
            "Do: Only if you want it, use the commands below, in order. Athena never runs them. "
            + (
                ""
                if installed or install
                else f"First install USBGuard: {distro.install_hint('usbguard')}. "
            )
            + "They install USBGuard, write a policy that allows what's plugged in now, open it "
            "for you to read, check two settings, install the policy, and turn USBGuard on. The "
            "settings should say ImplicitPolicyTarget=block, so new devices wait for you, and "
            "PresentDevicePolicy=apply-policy. Before you install the policy, open rules.conf in "
            "a text editor and add these lines at the top:\n"
            f"{POLICY}\n"
            "Careful: started with no policy, USBGuard blocks every device, including your USB "
            "keyboard and mouse. Have a second way in first, like a laptop's own keyboard "
            "(usually not on USB, but check) or SSH. To undo, run sudo systemctl disable --now "
            "usbguard.\n"
            "What it can't do: the kernel has already read a device's descriptors before "
            "USBGuard decides, and it doesn't help against electrical attacks.",
            *actions,
        )
    ], [_check("usbguard", "ran")]


def _truthy(value: str | None) -> bool | None:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in ("true", "1", "yes", "on"):
        return True
    if lowered in ("false", "0", "no", "off"):
        return False
    return None


def _automount_kde(kde: dict) -> tuple[list[Finding], list[Check]]:
    loads = _truthy(kde.get("autoload"))
    settings = kde.get("settings", {})
    enabled = _truthy(settings.get("AutomountEnabled"))
    on_plug = _truthy(settings.get("AutomountOnPlugin"))
    if loads is False or enabled is False or on_plug is False:
        return [], [_check("automount", "ran")]
    if loads and enabled and on_plug:
        return [
            section.finding(
                "recon.usb.automount_on",
                "usb:automount:kde",
                "low",
                "likely",
                "From KDE's kded and device automounter settings in your config folder.",
                "Your desktop mounts new drives by itself",
                "Saw: KDE's device automounter is on, and set to mount drives when they're "
                "plugged in.\n"
                "Means: A drive's filesystem is read by the kernel as soon as it's mounted. "
                "Turning this off means you choose when, so a stick you don't trust is never "
                "read by surprise.\n"
                "Do: Open the setting below, and turn off mounting when a device is attached.",
                Action(
                    "open",
                    "Open KDE's automount settings",
                    ("kcmshell6", "kcm_device_automounter"),
                    "user_change",
                ),
            )
        ], [_check("automount", "ran")]
    return [], [
        _check(
            "automount",
            "unsupported",
            "KDE's automount settings aren't all written down, and its defaults differ between "
            "versions, so Athena doesn't guess. Look in System Settings, under Disks & Cameras, "
            "Device Auto-Mount.",
        )
    ]


def _gnome_value(probes: dict, key: str) -> bool | None:
    source = probes.get(f"gsettings_{key}")
    return _truthy(source.get("stdout")) if _ok(source) else None


def _automount_gnome(probes: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = [], []
    automount = _gnome_value(probes, "automount")
    if automount is None:
        checks.append(
            _check(
                "automount",
                "skipped",
                f"{_why(probes.get('gsettings_automount'), 'gsettings')}. To check yourself: "
                f"gsettings get {_GSETTINGS} automount",
            )
        )
    else:
        checks.append(_check("automount", "ran"))
    if automount:
        opens = _gnome_value(probes, "automount-open")
        findings.append(
            section.finding(
                "recon.usb.automount_on",
                "usb:automount:gnome",
                "low",
                "certain",
                "From gsettings, GNOME's settings store.",
                "Your desktop mounts new drives by itself",
                "Saw: GNOME's automount setting is true"
                + (", and it opens a window for each drive." if opens else ".")
                + "\nMeans: A drive's filesystem is read by the kernel as soon as it's mounted. "
                "Turning this off means you choose when.\n"
                "Do: Run the command below to turn it off.",
                Action(
                    "off",
                    "Turn automount off",
                    ("gsettings", "set", _GSETTINGS, "automount", "false"),
                    "user_change",
                    undo=("gsettings", "set", _GSETTINGS, "automount", "true"),
                ),
            )
        )
    never = _gnome_value(probes, "autorun-never")
    if never is None:
        checks.append(
            _check(
                "autorun",
                "skipped",
                f"{_why(probes.get('gsettings_autorun-never'), 'gsettings')}. To check yourself: "
                f"gsettings get {_GSETTINGS} autorun-never",
            )
        )
        return findings, checks
    checks.append(_check("autorun", "ran"))
    if never is False:
        findings.append(
            section.finding(
                "recon.usb.autorun_prompt",
                "usb:autorun:gnome",
                "low",
                "certain",
                "From gsettings, GNOME's settings store.",
                "Your desktop offers to open or run software from new media",
                "Saw: GNOME's autorun-never setting is false.\n"
                "Means: Your desktop offers to open or run software from new media. One click "
                "on the wrong button runs what a stranger put on a stick.\n"
                "Do: Run the command below, so it never asks.",
                Action(
                    "never",
                    "Never offer to run software from media",
                    ("gsettings", "set", _GSETTINGS, "autorun-never", "true"),
                    "user_change",
                    undo=("gsettings", "set", _GSETTINGS, "autorun-never", "false"),
                ),
            )
        )
    return findings, checks


def _automount(desktop: dict, probes: dict) -> tuple[list[Finding], list[Check]]:
    kind = desktop.get("kind", "")
    if kind == "kde":
        return _automount_kde(desktop.get("kde", {}))
    if kind == "gnome":
        return _automount_gnome(probes)
    shown = ", ".join(desktop.get("names", [])) or "no desktop"
    return [], [
        _check(
            "automount",
            "unsupported",
            f"Athena knows KDE's and GNOME's automount settings, and this is {shown}. Check your "
            "desktop's settings for mounting drives when they're plugged in.",
        )
    ]


def bolt_devices(text: str) -> list[dict]:
    """Thunderbolt devices from `boltctl list`: each one's uuid and status. Names aren't kept."""
    found: list[dict] = []
    for line in text.splitlines():
        stripped = line.strip(" │├└─●\t")
        if line.lstrip().startswith("●"):
            found.append({"uuid": "", "status": ""})
        elif found and ":" in stripped:
            key, value = (part.strip() for part in stripped.split(":", 1))
            if key in ("uuid", "status"):
                found[-1][key] = value
    return found


def _thunderbolt(data: dict, probes: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = [], []
    domains = data.get("thunderbolt", {}).get("domains")
    units = data.get("iommu", {}).get("units")
    if units is None:
        checks.append(_check("iommu", "failed", "Couldn't list /sys/class/iommu."))
    else:
        checks.append(_check("iommu", "ran"))
    if domains is None:
        checks.append(
            _check("thunderbolt", "failed", "Couldn't list /sys/bus/thunderbolt/devices.")
        )
        return findings, checks
    if domains and units == []:
        findings.append(
            section.finding(
                "recon.hw.iommu_off",
                "hw:iommu",
                "medium",
                "likely",
                "From /sys/bus/thunderbolt and /sys/class/iommu.",
                "Fast ports aren't fenced off from memory",
                f"Saw: {len(domains)} Thunderbolt or USB4 controller"
                f"{'s' if len(domains) != 1 else ''}, and no IOMMU in /sys/class/iommu.\n"
                "Means: Devices on fast ports could read memory directly. An IOMMU limits each "
                "device to its own part of memory.\n"
                "Do: Turn on the IOMMU in your firmware settings (it may be called VT-d or "
                "AMD-Vi). To see what the kernel was started with:",
                Action("cmdline", "See the kernel's start options", ("cat", "/proc/cmdline")),
            )
        )
    if not domains:
        checks.append(_check("thunderbolt", "ran"))
        return findings, checks
    source = probes.get("boltctl")
    if not _ok(source):
        checks.append(
            _check(
                "thunderbolt",
                "skipped",
                f"A Thunderbolt controller is here, but {_why(source, 'boltctl')}, so Athena "
                "couldn't see which devices wait for approval.",
            )
        )
        return findings, checks
    checks.append(_check("thunderbolt", "ran"))
    for device in bolt_devices(source.get("stdout", "")):
        if device["status"] in ("authorized", "authorized-newkey", "authorized-dponly", ""):
            continue
        uuid = device["uuid"] if _UUID.match(device["uuid"]) else ""
        actions = []
        if uuid:
            actions = [
                Action(
                    "authorize",
                    "Allow it this time",
                    ("boltctl", "authorize", uuid),
                    "system_change",
                ),
                Action(
                    "enroll",
                    "Allow it from now on",
                    ("boltctl", "enroll", uuid),
                    "system_change",
                    undo=("boltctl", "forget", uuid),
                ),
            ]
        findings.append(
            section.finding(
                "recon.hw.thunderbolt_unauthorised",
                f"hw:thunderbolt:{uuid or 'unknown'}",
                "info",
                "certain",
                "From boltctl list.",
                "A Thunderbolt device is waiting for approval",
                f"Saw: boltctl lists a device with status {device['status']}.\n"
                "Means: It's connected, but can't use the fast connection until you allow it.\n"
                "Do: If it's yours, allow it with one of the commands below. If not, unplug it.",
                *actions,
            )
        )
    return findings, checks


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    usb = data.get("usb")
    if not isinstance(usb, dict) or not usb.get("read"):
        error = usb.get("error", "") if isinstance(usb, dict) else ""
        reason = f"Couldn't read /sys/bus/usb/devices{': ' + error if error else ''}."
        return [], [
            _check("usb_devices", "failed", f"{reason} To look yourself: lsusb"),
        ]
    findings: list[Finding] = []
    checks = [_check("usb_devices", "ran")]
    devices = usb["devices"]
    unread = [
        device["name"]
        for device in devices
        if not device["interfaces_from"] and device.get("authorized") is not False
    ]
    blocked_unread = [
        device["name"]
        for device in devices
        if not device["interfaces"] and device.get("authorized") is False
    ]
    if unread or blocked_unread:
        names = ", ".join(unread + blocked_unread)
        checks.append(
            _check(
                "usb_interfaces",
                "skipped",
                f"Couldn't read the parts of {names}, so the rules couldn't judge "
                f"{'it' if len(unread + blocked_unread) == 1 else 'them'}. To look yourself: "
                "lsusb -v",
            )
        )
    else:
        checks.append(_check("usb_interfaces", "ran"))
    ids = data.get("ids", {})
    if ids.get("read"):
        checks.append(_check("usb_names", "ran"))
    elif ids.get("error") == "missing":
        checks.append(
            _check(
                "usb_names",
                "skipped",
                "There's no usb.ids list on this computer, so devices aren't named. It comes "
                f"with the hwdata package. To install it, {distro.install_hint('hwdata')}",
            )
        )
    else:
        checks.append(
            _check("usb_names", "failed", f"Couldn't read {ids.get('path') or 'usb.ids'}.")
        )
    inputs = data.get("input", {})
    if inputs.get("read"):
        checks.append(_check("input_devices", "ran"))
    else:
        checks.append(
            _check(
                "input_devices",
                "failed",
                "Couldn't read /proc/bus/input/devices. To look yourself: "
                "cat /proc/bus/input/devices",
            )
        )
    probes = data.get("probes", {})
    journal = probes.get("journal")
    events = None
    # grep finding nothing is exit 1, which is still an answer.
    found = plug_events(journal.get("stdout", "")) if _answered(journal) else []
    if _answered(journal) and journal.get("exit_code") in (0, 1) and (found or not devices):
        events = found
        checks.append(_check("plug_events", "ran"))
    elif _answered(journal) and journal.get("exit_code") in (0, 1):
        # Devices are attached, but the journal named none of them. That's what an account
        # that can't read the kernel's log sees, so it isn't "nothing was plugged in".
        checks.append(
            _check(
                "plug_events",
                "skipped",
                "The kernel's log showed no USB devices, though some are attached. This account "
                "probably can't read it (it's often only readable by the wheel or adm group). "
                "To look yourself: journalctl -k -b -g 'New USB device'",
            )
        )
    else:
        checks.append(
            _check(
                "plug_events",
                "skipped",
                f"Couldn't read the kernel's log of USB devices this boot: "
                f"{_why(journal, 'journalctl')}. It's often only readable by the wheel or adm "
                "group. To look yourself: journalctl -k -b -g 'New USB device'",
            )
        )
    mounted = data.get("mounts") or {}
    findings.append(_inventory(usb, inputs, events, mounted))
    if mounted:
        unread = [disk for disk, info in mounted.items() if not info.get("read")]
        checks.append(
            _check(
                "mounts",
                "failed" if unread else "ran",
                "Couldn't read /proc/self/mountinfo or /proc/mounts, so Athena can't say whether "
                "a USB disk is mounted."
                if unread
                else "",
            )
        )
    default_devices = _default_devices(probes)
    networked = [
        device
        for device in devices
        if not usb_rules.built_in(device)
        and any(usb_rules.is_network(part) for part in device["interfaces"])
    ]
    if networked:
        if default_devices is None:
            checks.append(
                _check(
                    "default_route",
                    "failed",
                    f"Couldn't read the default route: {_why(probes.get('routes'), 'ip')}. To "
                    "look yourself: ip route show default",
                )
            )
        else:
            checks.append(_check("default_route", "ran"))
    findings += usb_rules.judge(devices, default_devices)
    for part in (
        _trust(usb),
        _guard(probes),
        _automount(data.get("desktop", {}), probes),
        _thunderbolt(data, probes),
    ):
        findings += part[0]
        checks += part[1]
    return findings, checks


_ODD = (
    "recon.usb.storage_and_keyboard",
    "recon.usb.name_says_drive",
    "recon.usb.adds_network",
    "recon.hw.iommu_off",
)


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    """Three short lines: what's attached, anything odd, and how new devices are treated."""
    ran = {check.id.rsplit(".", 1)[-1]: check.status for check in checks}
    if ran.get("usb_devices") != "ran":
        return ["Couldn't read USB devices", "See What I couldn't check"]
    inventory = next((f for f in findings if f.rule == "recon.usb.attached"), None)
    lines = [inventory.title if inventory else "USB devices read"]
    odd = [finding for finding in findings if finding.rule in _ODD]
    if odd:
        worst = min(odd, key=lambda f: ("high", "medium", "low", "info").index(f.severity))
        more = f" (+{len(odd) - 1})" if len(odd) > 1 else ""
        lines.append(f"{worst.title}{more}")
    elif ran.get("usb_interfaces") == "ran":
        lines.append("Nothing odd found")
    else:
        lines.append("Some devices couldn't be read")
    guard = any(finding.rule == "recon.usb.guard_off" for finding in findings)
    trusting = any(finding.rule == "recon.usb.trust_on_plug" for finding in findings)
    if ran.get("usbguard") != "ran":
        lines.append("USBGuard: couldn't check")
    elif guard:
        lines.append("USBGuard off" + (", new devices trusted" if trusting else ""))
    else:
        lines.append("USBGuard on")
    return lines
