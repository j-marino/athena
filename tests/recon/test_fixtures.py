"""The recorded fixtures hold no real person's identifiers.

Placeholders, set by `scripts/record_recon_fixtures.py`:

- Hardware addresses: `00:00:5e:00:53:NN` (RFC 7042's documentation range), or `02:00:5e:00:53:NN`
  for one that was locally administered. `00:00:00:00:00:00` and `ff:ff:ff:ff:ff:ff` are allowed.
- Public IPv4: `203.0.113.0/24` and `198.51.100.0/24` (RFC 5737). Public IPv6: `2001:db8::/32`.
- Wi-Fi names: `Home-Network` and `Nearby-NN`.
"""

import ipaddress
import re
from pathlib import Path

from athena.core import parsing

MAC = re.compile(
    r"(?i)(?<![0-9a-f])[0-9a-f]{2}(\\?[:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}(?![0-9a-f])"
)
BARE_MAC_NAME = re.compile(r"\bwlx([0-9a-f]{12})\b")
PLACEHOLDER = re.compile(r"(?i)0[02]:00:5e:00:53:[0-9a-f]{2}")
ALLOWED = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOCUMENTATION = [ipaddress.ip_network(net) for net in ("203.0.113.0/24", "198.51.100.0/24")]
FIXTURES = Path(__file__).parent / "fixtures"


def fixture_texts():
    for path in sorted(FIXTURES.rglob("*")):
        if path.is_file() and not path.is_symlink() and path.name != "descriptors":
            yield path, path.read_text(errors="replace")


def mac_is_placeholder(text: str) -> bool:
    plain = re.sub(r"\\?[:-]", ":", text).lower()
    return plain in ALLOWED or bool(PLACEHOLDER.fullmatch(plain))


def test_the_mac_check_catches_real_addresses():
    for real in ("10:20:30:40:50:60", "AA\\:BB\\:CC\\:11\\:22\\:33", "12-34-56-78-9a-bc"):
        found = MAC.search(f"x {real} y")
        assert found and not mac_is_placeholder(found.group(0)), real
    assert mac_is_placeholder("00\\:00\\:5e\\:00\\:53\\:0a")
    assert mac_is_placeholder("02:00:5e:00:53:01")


def test_no_fixture_holds_a_real_hardware_address():
    assert FIXTURES.is_dir()
    bad = []
    for path, text in fixture_texts():
        for found in MAC.finditer(text):
            if not mac_is_placeholder(found.group(0)):
                bad.append(f"{path.relative_to(FIXTURES)}: {found.group(0)}")
        for found in BARE_MAC_NAME.finditer(text):
            digits = ":".join(re.findall("..", found.group(1)))
            if not mac_is_placeholder(digits):
                bad.append(f"{path.relative_to(FIXTURES)}: {found.group(0)}")
    assert bad == []


def test_no_fixture_holds_a_real_public_address():
    bad = []
    for path, text in fixture_texts():
        for found in IPV4.finditer(text):
            try:
                address = ipaddress.IPv4Address(found.group(0))
            except ValueError:
                continue
            if address.is_global and not any(address in net for net in DOCUMENTATION):
                bad.append(f"{path.relative_to(FIXTURES)}: {address}")
    assert bad == []


def test_wifi_names_are_placeholders(command_output):
    for line in command_output("nmcli-wifi.txt").splitlines():
        name = parsing.nmcli_fields(line)[1]
        assert name == "" or re.fullmatch(r"Home-Network|Nearby-\d\d", name), name


def test_the_fixtures_cover_what_each_phase_needs(command_output):
    for name in (
        "ss-tunae.txt",
        "ss-tunap.txt",
        "ip-route-default.json",
        "ip-6-route-default.json",
        "ip-link.json",
        "ip-neigh.json",
        "resolvectl-status.txt",
        "nmcli-wifi.txt",
        "nmcli-connections.txt",
        "boltctl-list.txt",
        "usbguard-active.txt",
        "usbguard-enabled.txt",
        "journal-usb.txt",
    ):
        assert (FIXTURES / "commands" / name).is_file(), name
        assert (FIXTURES / "commands" / f"{name}.exit").is_file(), name
    devices = FIXTURES / "sys" / "bus" / "usb" / "devices"
    assert (devices / "usb1" / "idVendor").is_file()
    assert any((device / "bInterfaceClass").is_file() for device in devices.iterdir())
    # Saved connections are read as TYPE and AUTOCONNECT only, never their names.
    for line in command_output("nmcli-connections.txt").splitlines():
        assert len(parsing.nmcli_fields(line)) == 2, line
