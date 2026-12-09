"""Record recon's test fixtures from this machine, with other people's identifiers replaced.

    uv run python scripts/record_recon_fixtures.py [--out tests/recon/fixtures]
    uv run python scripts/record_recon_fixtures.py --usb-only --out tests/recon/fixtures/plain-stick

It reads as a plain user, with no root, no Wi-Fi rescan and no network traffic. Commands go through
`athena.safety.probe`, so only ones on its fixed list can run. The sysfs USB tree is copied file by
file, keeping its links, so a collector can be pointed at it with `SYS_ROOT`.

What it replaces, consistently across every file, so the same thing keeps the same placeholder:

- Hardware addresses (MACs, BSSIDs, `wlx...` names): `00:00:5e:00:53:NN`, the range RFC 7042 sets
  aside for documentation, or `02:00:5e:00:53:NN` for one that was locally administered (random).
- Public IPv4 addresses: `203.0.113.N`, then `198.51.100.N` (RFC 5737).
- Public IPv6 addresses: `2001:db8:...` (RFC 3849). This machine's own /64 keeps its host part.
- Link-local IPv6 addresses: `fe80::5e:N`.
- Wi-Fi names: `Home-Network` for the one in use, `Nearby-NN` for the rest. Hidden ones stay empty.
- The username, hostname and machine id, if they appear: `user`, `host`, and zeros.
- A USB device's serial number: `SERIAL-REDACTED`. A controller's "serial" is its PCI address, and
  stays. A serial can tell one stick from every other, so it's never kept.

`--usb-only` records just the USB tree and its disks, for a fixture of one device, like a stick
plugged in for the recording.

Read every file before committing it. `tests/recon/test_fixtures.py` fails on any hardware address
outside the placeholder ranges.
"""

import argparse
import getpass
import ipaddress
import os
import re
import shutil
import socket
from pathlib import Path

from athena.core import parsing
from athena.safety import probe

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "tests" / "recon" / "fixtures"
WIFI = (
    "nmcli",
    "-t",
    "-f",
    "IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN,FREQ",
    "device",
    "wifi",
    "list",
    "--rescan",
    "no",
)
JOURNAL = (
    "journalctl",
    "-k",
    "-b",
    "-o",
    "cat",
    "--no-pager",
    "-g",
    "usb [0-9.-]+: (New USB device found|new .*USB device)",
)
COMMANDS = {
    "ss-tunae.txt": ("ss", "-H", "-tunae"),
    "ss-tunap.txt": ("ss", "-H", "-tunap"),
    "ss-tuln.txt": ("ss", "-H", "-tuln"),
    "ip-route-default.json": ("ip", "-j", "route", "show", "default"),
    "ip-6-route-default.json": ("ip", "-j", "-6", "route", "show", "default"),
    "ip-link.json": ("ip", "-d", "-j", "link", "show"),
    "ip-neigh.json": ("ip", "-j", "neigh"),
    "resolvectl-status.txt": ("resolvectl", "status"),
    "resolvectl-dns.txt": ("resolvectl", "dns"),
    "nmcli-wifi.txt": WIFI,
    "nmcli-connections.txt": ("nmcli", "-t", "-f", "TYPE,AUTOCONNECT", "connection", "show"),
    "boltctl-list.txt": ("boltctl", "list"),
    "usbguard-active.txt": ("systemctl", "is-active", "usbguard"),
    "usbguard-enabled.txt": ("systemctl", "is-enabled", "usbguard"),
    "gsettings-automount.txt": (
        "gsettings",
        "get",
        "org.gnome.desktop.media-handling",
        "automount",
    ),
    "gsettings-automount-open.txt": (
        "gsettings",
        "get",
        "org.gnome.desktop.media-handling",
        "automount-open",
    ),
    "gsettings-autorun-never.txt": (
        "gsettings",
        "get",
        "org.gnome.desktop.media-handling",
        "autorun-never",
    ),
    "journal-usb.txt": JOURNAL,
    "rfkill.json": ("rfkill", "-J"),
}
# The attributes R1 reads from each USB device and interface. Others are left out, since some, like
# `remove`, are write-only and some change on every read.
USB_ATTRIBUTES = {
    "authorized",
    "authorized_default",
    "interface_authorized_default",
    "bAlternateSetting",
    "bcdDevice",
    "bConfigurationValue",
    "bDeviceClass",
    "bDeviceProtocol",
    "bDeviceSubClass",
    "bInterfaceClass",
    "bInterfaceNumber",
    "bInterfaceProtocol",
    "bInterfaceSubClass",
    "bmAttributes",
    "bMaxPacketSize0",
    "bMaxPower",
    "bNumConfigurations",
    "bNumEndpoints",
    "bNumInterfaces",
    "busnum",
    "descriptors",
    "devnum",
    "devpath",
    "idProduct",
    "idVendor",
    "interface",
    "manufacturer",
    "maxchild",
    "modalias",
    "product",
    "removable",
    "rx_lanes",
    "serial",
    "speed",
    "tx_lanes",
    "version",
}
PORT_ATTRIBUTES = {"connect_type", "state", "location"}
# What the found-stick guide reads from a disk and its partitions.
BLOCK_ATTRIBUTES = {"dev", "ro", "size", "removable", "partition"}
SERIAL_PLACEHOLDER = "SERIAL-REDACTED\n"
_CONTROLLER = re.compile(r"^usb\d+$")
MAC = re.compile(r"(?i)\b[0-9a-f]{2}(?P<sep>\\?[:-])[0-9a-f]{2}(?:(?P=sep)[0-9a-f]{2}){4}\b")
WLX = re.compile(r"\bwlx[0-9a-f]{12}\b")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6 = re.compile(r"(?i)(?<![0-9a-f:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![0-9a-f:])")
KEEP_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


class Redactor:
    def __init__(self) -> None:
        self.macs: dict[str, str] = {}
        self.ipv4: dict[str, str] = {}
        self.ipv6: dict[str, str] = {}
        self.ssids: dict[str, str] = {}
        self.own_prefixes: set[ipaddress.IPv6Network] = set()
        self.words = {getpass.getuser(): "user", socket.gethostname().split(".")[0]: "host"}
        try:
            machine_id = Path("/etc/machine-id").read_text().strip()
        except OSError:
            machine_id = ""
        self.machine_id = machine_id

    def mac(self, text: str, separator: str = ":") -> str:
        plain = re.sub(r"\\?[:-]", ":", text).lower()
        if plain in KEEP_MACS or plain.startswith("00:00:5e:00:53") or plain.startswith("02:00:5e"):
            return text
        if plain not in self.macs:
            local = int(plain[:2], 16) & 0x02
            count = sum(1 for value in self.macs.values() if value.startswith("02:") == bool(local))
            self.macs[plain] = f"{'02' if local else '00'}:00:5e:00:53:{count:02x}"
        return self.macs[plain].replace(":", separator)

    def address4(self, text: str) -> str:
        try:
            address = ipaddress.IPv4Address(text)
        except ValueError:
            return text
        if not address.is_global or address in ipaddress.ip_network("203.0.113.0/24"):
            return text
        if text not in self.ipv4:
            count = len(self.ipv4)
            self.ipv4[text] = (
                f"203.0.113.{count + 1}" if count < 250 else f"198.51.100.{count - 249}"
            )
        return self.ipv4[text]

    def address6(self, text: str) -> str:
        try:
            address = ipaddress.IPv6Address(text)
        except ValueError:
            return text
        if address in ipaddress.ip_network("2001:db8::/32"):
            return text
        if address.is_link_local:
            if text not in self.ipv6:
                count = sum(1 for value in self.ipv6.values() if value.startswith("fe80"))
                self.ipv6[text] = f"fe80::5e:{count + 1:x}"
            return self.ipv6[text]
        if not address.is_global:
            return text
        if text not in self.ipv6:
            network = ipaddress.ip_network(f"{address}/64", strict=False)
            if network in self.own_prefixes:
                host = int(address) & ((1 << 64) - 1)
                self.ipv6[text] = str(ipaddress.IPv6Address((0x20010DB8_00000001 << 64) | host))
            else:
                count = sum(1 for value in self.ipv6.values() if value.startswith("2001:db8:ff"))
                self.ipv6[text] = f"2001:db8:ff{count:02x}::{count + 1:x}"
        return self.ipv6[text]

    def _bare_mac(self, digits: str) -> str:
        """A hardware address written without separators, as in a `wlx...` interface name."""
        return self.mac(":".join(re.findall("..", digits))).replace(":", "")

    def text(self, text: str) -> str:
        text = MAC.sub(lambda m: self.mac(m.group(0), m.group("sep")), text)
        text = WLX.sub(lambda m: "wlx" + self._bare_mac(m.group(0)[3:]), text)
        text = IPV6.sub(lambda m: self.address6(m.group(0)), text)
        text = IPV4.sub(lambda m: self.address4(m.group(0)), text)
        for word, placeholder in self.words.items():
            if word:
                text = re.sub(rf"\b{re.escape(word)}\b", placeholder, text)
        if self.machine_id:
            text = text.replace(self.machine_id, "0" * len(self.machine_id))
        return text

    def wifi(self, text: str) -> str:
        """The Wi-Fi list, field by field: IN-USE, SSID, BSSID, SECURITY, SIGNAL, CHAN, FREQ.

        It's done by field rather than with `text`, so a name can never be mistaken for an address,
        and the network in use is named first, wherever it is in the list.
        """
        rows = [parsing.nmcli_fields(line) for line in text.splitlines()]
        for fields in rows:
            if len(fields) >= 3 and fields[0] == "*" and fields[1]:
                self.ssids.setdefault(fields[1], "Home-Network")
        lines = []
        for fields in rows:
            if len(fields) >= 3:
                if fields[1] and fields[1] not in self.ssids:
                    count = sum(1 for name in self.ssids.values() if name.startswith("Nearby"))
                    self.ssids[fields[1]] = f"Nearby-{count + 1:02d}"
                fields[1] = self.ssids.get(fields[1], "")
                fields[2] = self.mac(fields[2], "\\:")
            lines.append(":".join(fields))
        return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def own_prefixes(redactor: Redactor) -> None:
    """This machine's own global IPv6 networks, read from its sockets' local addresses."""
    result = probe.run(("ss", "-H", "-tunae"))
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) > 4:
            host = fields[4].rpartition(":")[0].strip("[]").split("%")[0]
            try:
                address = ipaddress.IPv6Address(host)
            except ValueError:
                continue
            if address.is_global:
                redactor.own_prefixes.add(ipaddress.ip_network(f"{address}/64", strict=False))


def record_commands(out: Path, redactor: Redactor) -> None:
    # The Wi-Fi list goes first, so names are known before anything else is replaced.
    names = sorted(COMMANDS, key=lambda name: name != "nmcli-wifi.txt")
    for name in names:
        result = probe.run(COMMANDS[name])
        if name == "nmcli-wifi.txt":
            clean = redactor.wifi(result.stdout)
        else:
            clean = redactor.text(result.stdout)
        (out / "commands" / name).write_text(clean)
        (out / "commands" / f"{name}.exit").write_text(f"{result.exit_code}\n")


def record_usb(out: Path, redactor: Redactor) -> None:
    sys_root = out / "sys"
    devices = Path("/sys/bus/usb/devices")
    for entry in sorted(devices.iterdir()):
        real = entry.resolve()
        relative = real.relative_to("/sys")
        target = sys_root / relative
        target.mkdir(parents=True, exist_ok=True)
        for attribute in sorted(real.iterdir()):
            if attribute.name in USB_ATTRIBUTES and attribute.is_file():
                try:
                    data = attribute.read_bytes()
                except OSError:
                    continue
                if attribute.name == "serial" and not _CONTROLLER.fullmatch(real.name):
                    data = SERIAL_PLACEHOLDER.encode()
                elif attribute.name != "descriptors":
                    data = redactor.text(data.decode("utf-8", "replace")).encode()
                (target / attribute.name).write_bytes(data)
            elif attribute.name == "driver" and attribute.is_symlink():
                driver = Path(os.readlink(attribute)).name
                (sys_root / "bus" / "usb" / "drivers" / driver).mkdir(parents=True, exist_ok=True)
                link = target / "driver"
                link.unlink(missing_ok=True)
                link.symlink_to(os.path.relpath(sys_root / "bus/usb/drivers" / driver, target))
            elif attribute.name.startswith("usb") and "-port" in attribute.name:
                port = target / attribute.name
                port.mkdir(exist_ok=True)
                for name in PORT_ATTRIBUTES:
                    try:
                        (port / name).write_text((attribute / name).read_text())
                    except OSError:
                        pass
            elif attribute.name == "port" and attribute.is_symlink():
                link = target / "port"
                link.unlink(missing_ok=True)
                link.symlink_to(os.readlink(attribute))
        link = sys_root / "bus" / "usb" / "devices" / entry.name
        link.parent.mkdir(parents=True, exist_ok=True)
        link.unlink(missing_ok=True)
        link.symlink_to(os.path.relpath(target, link.parent))
    # What each USB device turned into: links in /sys/class that lead into a USB device.
    for kind in ("block", "input", "net", "bluetooth", "sound"):
        folder = Path("/sys/class") / kind
        if not folder.is_dir():
            continue
        for entry in sorted(folder.iterdir()):
            real = entry.resolve()
            if "/usb" not in str(real):
                continue
            target = sys_root / real.relative_to("/sys")
            target.mkdir(parents=True, exist_ok=True)
            if kind == "block":
                for name in BLOCK_ATTRIBUTES:
                    try:
                        (target / name).write_bytes((real / name).read_bytes())
                    except OSError:
                        pass
            link = sys_root / "class" / kind / entry.name
            link.parent.mkdir(parents=True, exist_ok=True)
            link.unlink(missing_ok=True)
            link.symlink_to(os.path.relpath(target, link.parent))
    iommu = sys_root / "class" / "iommu"
    iommu.mkdir(parents=True, exist_ok=True)
    for entry in sorted(Path("/sys/class/iommu").glob("*")):
        (iommu / entry.name).mkdir(exist_ok=True)


def record_files(out: Path, redactor: Redactor) -> None:
    files = out / "files"
    files.mkdir(parents=True, exist_ok=True)
    (files / "proc-bus-input-devices.txt").write_text(
        redactor.text(Path("/proc/bus/input/devices").read_text())
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--usb-only", action="store_true", help="Record only the USB tree.")
    arguments = parser.parse_args()
    out = arguments.out
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    redactor = Redactor()
    if not arguments.usb_only:
        (out / "commands").mkdir()
        own_prefixes(redactor)
        record_commands(out, redactor)
    record_usb(out, redactor)
    if not arguments.usb_only:
        record_files(out, redactor)
    # git keeps no empty folders, and a folder like class/iommu/ivhd0 means something.
    for folder in sorted(out.rglob("*")):
        if folder.is_dir() and not folder.is_symlink() and not any(folder.iterdir()):
            (folder / ".keep").write_text("")
    print(f"Recorded into {out}. Read every file before committing it.")
    print(f"Replaced {len(redactor.macs)} hardware addresses, {len(redactor.ipv4)} IPv4,")
    print(f"{len(redactor.ipv6)} IPv6 addresses and {len(redactor.ssids)} Wi-Fi names.")


if __name__ == "__main__":
    main()
