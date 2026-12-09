"""Rules for odd USB devices: pure functions of the device list `usb_sysfs.read` returns.

Every rule here judges what a device claims to be, and a device can claim anything. So none is
ever more than `possible`: they say what a device looks like, never what it is
(docs/recon-plan.md, 3.2). Rule ids are permanent.

A security key, like a YubiKey, is a keyboard (to type one-time codes) plus a FIDO part. It has
no storage part, so it never trips `recon.usb.storage_and_keyboard`, and it's named for what it is.
"""

import re

from athena.contract import Action, Evidence, Finding
from athena.domains.recon import section
from athena.domains.recon.usb_sysfs import KERNEL_NAME

BASIS = (
    "From the parts the device lists in sysfs. A device can claim to be anything, so this is "
    "what it says it is, not proof."
)
# Drivers for the network cards a small computer posing as a stick would use, and phones too.
NETWORK_DRIVERS = {
    "cdc_ether",
    "rndis_host",
    "cdc_ncm",
    "cdc_eem",
    "cdc_mbim",
    "cdc_subset",
    "ipheth",
    "qmi_wwan",
    "r8152",
    "ax88179_178a",
    "asix",
}
_DRIVE_WORDS = re.compile(
    r"\b(disk|flash|drive|thumb ?drive|pen ?drive|usb ?stick|memory ?stick|mass ?storage)\b", re.I
)
_HEX_ID = re.compile(r"^[0-9a-f]{4}$")
CLASS_WORDS = {
    "01": "sound",
    "02": "communications",
    "03": "input device",
    "05": "physical input",
    "06": "camera (still images)",
    "07": "printer",
    "08": "storage",
    "09": "hub",
    "0a": "data line",
    "0b": "smart card",
    "0d": "content protection",
    "0e": "camera",
    "0f": "health device",
    "10": "audio and video",
    "11": "USB-C information",
    "12": "USB-C bridge",
    "dc": "diagnostic",
    "e0": "wireless",
    "ef": "miscellaneous",
    "fe": "application-specific",
    "ff": "maker-specific",
}
MADE_WORDS = {
    "disk": "a disk",
    "network": "a network card",
    "input": "an input device",
    "bluetooth": "a Bluetooth radio",
    "serial": "a serial port",
    "sound": "a sound card",
    "camera": "a camera",
}


def is_storage(part: dict) -> bool:
    return part.get("class") == "08"


def is_keyboard(part: dict) -> bool:
    """A HID part that says it's a boot keyboard, or whose report descriptor says keyboard."""
    if part.get("class") != "03":
        return False
    return part.get("protocol") == "01" or bool(part.get("hid", {}).get("keyboard"))


def is_fido(part: dict) -> bool:
    return part.get("class") == "03" and bool(part.get("hid", {}).get("fido"))


def is_network(part: dict) -> bool:
    if part.get("driver") in NETWORK_DRIVERS:
        return True
    if any(made.get("kind") == "network" for made in part.get("made", [])):
        return True
    claim = (part.get("class"), part.get("subclass"), part.get("protocol"))
    # CDC Ethernet, EEM and NCM, and RNDIS in its two forms.
    return (
        (claim[0] == "02" and claim[1] in ("06", "0c", "0d"))
        or claim == ("e0", "01", "03")
        or claim == ("ef", "04", "01")
    )


def built_in(device: dict) -> bool:
    """`removable=fixed` means it's wired inside the machine. Anything else may be plugged in."""
    return device.get("removable") == "fixed"


def where(device: dict) -> str:
    return "built in" if built_in(device) else "plugged in"


def ids(device: dict) -> str:
    return f"{device.get('vendor_id') or '????'}:{device.get('product_id') or '????'}"


def name(device: dict) -> str:
    """A plain name: from usb.ids if listed, else what the device calls itself, else its ids."""
    listed = " ".join(
        part for part in (device.get("vendor_name", ""), device.get("product_name", "")) if part
    )
    if device.get("product_name"):
        return listed
    claimed = " ".join(
        part for part in (device.get("manufacturer", ""), device.get("product", "")) if part
    )
    if claimed:
        return f'"{claimed}"'
    return listed or "a device with no name"


def label(device: dict) -> str:
    return f"{device.get('name', '?')}, {name(device)} ({ids(device)})"


def part_words(part: dict) -> str:
    """What one part (interface) says it is, in plain words."""
    if is_keyboard(part):
        word = "keyboard"
    elif is_fido(part):
        word = "security key (FIDO)"
    elif part.get("class") == "03" and part.get("hid", {}).get("mouse"):
        word = "mouse"
    elif is_network(part):
        word = "network card"
    elif (part.get("class"), part.get("subclass"), part.get("protocol")) == ("e0", "01", "01"):
        word = "Bluetooth radio"
    else:
        word = CLASS_WORDS.get(part.get("class", ""), f"class {part.get('class') or '??'}")
    return word


def kind(device: dict) -> str:
    """What the whole device looks like, from its parts."""
    parts = device.get("interfaces", [])
    if device.get("hub"):
        return "hub"
    if any(is_fido(part) for part in parts) and not any(is_storage(part) for part in parts):
        if any(is_keyboard(part) for part in parts):
            return "security key, with a keyboard part to type one-time codes"
        return "security key"
    words = []
    for part in parts:
        word = part_words(part)
        if word not in words and word != "data line":
            words.append(word)
    return joined(words) if words else "unknown"


def joined(words: list[str]) -> str:
    """ "a", "a and b", "a, b and c"."""
    if len(words) < 2:
        return "".join(words)
    return f"{', '.join(words[:-1])} and {words[-1]}"


def article(words: str) -> str:
    return f"an {words}" if words[:1] in "aeiou" else f"a {words}"


def made(device: dict) -> list[dict]:
    return [item for part in device.get("interfaces", []) for item in part.get("made", [])]


def made_text(device: dict) -> str:
    return joined(
        [f"{MADE_WORDS.get(item['kind'], item['kind'])} ({item['name']})" for item in made(device)]
    )


def claims(device: dict) -> str:
    """Each part's class, subclass and protocol, like `08:06:50 03:01:01`."""
    return " ".join(
        f"{part.get('class', '??')}:{part.get('subclass', '??')}:{part.get('protocol', '??')}"
        for part in device.get("interfaces", [])
    )


def _evidence(device: dict) -> tuple[Evidence, ...]:
    return (Evidence("sysfs", "excerpt", "interfaces", text=claims(device), trust="external"),)


def _external(device: dict) -> bool:
    return bool(device.get("product") or device.get("manufacturer"))


def _subject(device: dict) -> str:
    return f"usb:{device.get('name', '?')}:{ids(device)}"


_INPUTS = Action(
    "inputs", "List keyboards and other input devices", ("cat", "/proc/bus/input/devices")
)
_FOUND = Action("found", "Steps for a USB stick you found", ("athena", "recon", "usb", "found"))


def storage_and_keyboard(device: dict) -> Finding | None:
    parts = device.get("interfaces", [])
    if not (any(is_storage(part) for part in parts) and any(is_keyboard(part) for part in parts)):
        return None
    blocked = device.get("authorized") is False
    turned = made_text(device)
    saw = f"Saw: {label(device)}, {where(device)}, has a storage part and a keyboard part."
    if turned:
        saw += f" The kernel made it into {turned}."
    if blocked:
        saw += " It's blocked right now (authorized is 0), so it can't type yet."
    return section.finding(
        "recon.usb.storage_and_keyboard",
        _subject(device),
        "low" if blocked else "high",
        "possible",
        BASIS,
        "A drive that can also type",
        f"{saw}\n"
        "Means: It looks like a drive, but it can also type. That's how a BadUSB attack types "
        "commands into your computer. A few real devices do this too, like a keyboard with a "
        "card reader built in.\n"
        "Do: If you don't know why it would need a keyboard, unplug it. Then check the input "
        "list below for a keyboard you don't own. To look at what's on a stick you found, use "
        "the found-stick steps.",
        _INPUTS,
        _FOUND,
        evidence=_evidence(device),
        external=_external(device),
    )


def name_says_drive(device: dict) -> Finding | None:
    parts = device.get("interfaces", [])
    if not parts:
        return None
    text = " ".join((device.get("product", ""), device.get("product_name", "")))
    if not _DRIVE_WORDS.search(text) or any(is_storage(part) for part in parts):
        return None
    types = any(is_keyboard(part) for part in parts)
    acting = "a keyboard" if types else article(kind(device))
    return section.finding(
        "recon.usb.name_says_drive",
        _subject(device),
        "medium",
        "possible",
        BASIS,
        "It calls itself a drive but isn't acting like one",
        f"Saw: {label(device)} has a name that says it's a drive, but it has no storage part. "
        f"It acts as {acting}.\n"
        "Means: It calls itself a drive but isn't acting like one. A real drive has a storage "
        "part. A device that pretends is often trying to be plugged in by someone who trusts "
        "the name."
        + (" This one can type, which is how a BadUSB attack works." if types else "")
        + "\n"
        "Do: Unplug it unless you know what it is. Then check the input list below.",
        _INPUTS,
        evidence=_evidence(device),
        external=_external(device),
    )


def adds_network(device: dict, default_devices: set[str] | None) -> Finding | None:
    """A plugged-in device that brings a network card. `default_devices` names the interfaces
    the default route uses, or is None if the routes couldn't be read."""
    if built_in(device):
        return None
    parts = [part for part in device.get("interfaces", []) if is_network(part)]
    if not parts:
        return None
    names = sorted(
        item["name"]
        for part in device.get("interfaces", [])
        for item in part.get("made", [])
        if item.get("kind") == "network" and KERNEL_NAME.match(item.get("name", ""))
    )
    drivers = sorted({part["driver"] for part in parts if part.get("driver")})
    routed = sorted(set(names) & (default_devices or set()))
    saw = f"Saw: {label(device)}, {where(device)}, added a network card"
    if names:
        saw += f" ({', '.join(names)})"
    if drivers:
        saw += f", run by {', '.join(drivers)}"
    saw += "."
    if routed:
        saw += (
            f" Your default route goes through {', '.join(routed)}, so your internet traffic does."
        )
    elif default_devices is None:
        saw += " Athena couldn't read your routes, so it doesn't know if traffic goes through it."
    actions = [Action("routes", "See where your traffic goes", ("ip", "route", "show", "default"))]
    actions += [
        Action(f"link-{item}", f"Look at {item}", ("ip", "address", "show", "dev", item))
        for item in names
    ]
    return section.finding(
        "recon.usb.adds_network",
        _subject(device),
        "high" if routed else "medium",
        "possible",
        BASIS,
        "A USB device added a network card",
        f"{saw}\n"
        "Means: Phones do this when you turn on USB tethering, and USB network adapters do it "
        "too. But a small computer posing as a USB stick can use it to take over your traffic.\n"
        "Do: If you didn't turn on tethering or plug in a network adapter, unplug it. Then check "
        "your default route again.",
        *actions,
        evidence=_evidence(device),
        external=_external(device),
    )


def unknown_ids(device: dict) -> Finding | None:
    if device.get("ids_known") is not False:
        return None
    vendor, product = device.get("vendor_id", ""), device.get("product_id", "")
    actions = ()
    if _HEX_ID.match(vendor) and _HEX_ID.match(product):
        actions = (
            Action(
                "describe",
                "See everything it says about itself",
                ("lsusb", "-v", "-d", f"{vendor}:{product}"),
            ),
        )
    return section.finding(
        "recon.usb.unknown_ids",
        _subject(device),
        "info",
        "certain",
        "Looked up in the usb.ids list on this computer.",
        "A USB device Athena can't name",
        f"Saw: {label(device)} reports ids that aren't in your usb.ids list.\n"
        "Means: That's not suspicious on its own. New and small makers are often missing from "
        "the list. It only means Athena can't name it.\n"
        "Do: Nothing, unless you don't recognise it. The command below shows everything it says "
        "about itself.",
        *actions,
        evidence=_evidence(device),
        external=_external(device),
    )


def judge(devices: list[dict], default_devices: set[str] | None) -> list[Finding]:
    found = []
    for device in devices:
        for rule in (storage_and_keyboard, name_says_drive, unknown_ids):
            result = rule(device)
            if result:
                found.append(result)
        result = adds_network(device, default_devices)
        if result:
            found.append(result)
    return found
