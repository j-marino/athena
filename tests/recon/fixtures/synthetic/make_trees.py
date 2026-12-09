"""Writes the synthetic sysfs trees in this folder. Made up, since no real device was recorded.

Run from the repository root: python tests/recon/fixtures/synthetic/make_trees.py
tests/recon/fixtures/synthetic. It replaces each case's `sys` folder, so check the diff.
"""

import os
import shutil
import sys
from pathlib import Path

OUT = Path(sys.argv[1])
PCI = "devices/pci0000:00/0000:00:14.0"

KEYBOARD = bytes.fromhex("05010906a101050719e029e715002501750195088102c0")
FIDO = bytes.fromhex("06d0f10901a1010920150026ff007508954081020921150026ff00750895409102c0")
MOUSE = bytes.fromhex(
    "05010902a1010901a100050919012903150025019503750181029501750581030501093009311581257f750895028106c0c0"
)


def write(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, bytes):
        path.write_bytes(value)
    else:
        path.write_text(f"{value}\n")


def link(path: Path, target: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(os.path.relpath(target, path.parent))


class Tree:
    def __init__(self, root: Path, authorized_default: str = "1"):
        self.root = root
        self.devices = root / "bus" / "usb" / "devices"
        self.drivers = root / "bus" / "usb" / "drivers"
        self.hub_dir = root / PCI / "usb1"
        self.attrs(self.hub_dir, "1d6b", "0002", "09", "fixed", maxchild=4)
        write(self.hub_dir / "authorized_default", authorized_default)
        write(self.hub_dir / "interface_authorized_default", "1")
        write(self.hub_dir / "manufacturer", "Linux 6.0 xhci-hcd")
        write(self.hub_dir / "product", "xHCI Host Controller")
        self.driver(self.hub_dir, "usb")
        link(self.devices / "usb1", self.hub_dir)
        self.interface(self.hub_dir, "1-0:1.0", "09", "00", "00", "hub")
        (root / "class" / "iommu" / "dmar0").mkdir(parents=True, exist_ok=True)
        write(root / "class" / "iommu" / "dmar0" / ".keep", "")

    def driver(self, folder: Path, name: str) -> None:
        target = self.drivers / name
        target.mkdir(parents=True, exist_ok=True)
        write(target / ".keep", "")
        link(folder / "driver", target)

    def attrs(self, folder, vendor, product, cls, removable, maxchild=0, authorized="1"):
        write(folder / "idVendor", vendor)
        write(folder / "idProduct", product)
        write(folder / "bcdDevice", "0100")
        write(folder / "bDeviceClass", cls)
        write(folder / "bDeviceSubClass", "00")
        write(folder / "bDeviceProtocol", "00")
        write(folder / "removable", removable)
        write(folder / "authorized", authorized)
        write(folder / "maxchild", maxchild)
        write(folder / "speed", "480")
        write(folder / "version", " 2.00")
        write(folder / "busnum", "1")

    def device(
        self,
        parent: Path,
        name,
        vendor,
        product,
        cls="00",
        removable="removable",
        strings=("", "", ""),
        maxchild=0,
        authorized="1",
        descriptors=b"",
    ):
        folder = parent / name
        self.attrs(folder, vendor, product, cls, removable, maxchild, authorized)
        for key, value in zip(("manufacturer", "product", "serial"), strings, strict=True):
            if value:
                write(folder / key, value)
        if descriptors:
            write(folder / "descriptors", descriptors)
        self.driver(folder, "usb")
        link(self.devices / name, folder)
        return folder

    def interface(self, device: Path, name, cls, sub, proto, driver="", report=b"", made=()):
        folder = device / name
        write(folder / "bInterfaceNumber", f"{int(name.rsplit('.', 1)[1]):02x}")
        write(folder / "bAlternateSetting", " 0")
        write(folder / "bInterfaceClass", cls)
        write(folder / "bInterfaceSubClass", sub)
        write(folder / "bInterfaceProtocol", proto)
        write(folder / "authorized", "1")
        if driver:
            self.driver(folder, driver)
        link(self.devices / name, folder)
        if report:
            vendor = (device / "idVendor").read_text().strip().upper()
            product = (device / "idProduct").read_text().strip().upper()
            hid = folder / f"0003:{vendor}:{product}.{int(name.rsplit('.', 1)[1]) + 1:04X}"
            write(hid / "report_descriptor", report)
        for path in made:
            target = folder / path
            target.mkdir(parents=True, exist_ok=True)
            write(target / ".keep", "")
            klass = path.split("/")[-2]
            if klass in ("net", "block"):
                link(self.root / "class" / klass / path.split("/")[-1], target)
        return folder


def badusb(root):
    tree = Tree(root)
    dev = tree.device(
        tree.hub_dir, "1-1", "0951", "1666", strings=("Kingston", "DataTraveler 3.0", "SYNTHETIC1")
    )
    tree.interface(
        dev,
        "1-1:1.0",
        "08",
        "06",
        "50",
        "usb-storage",
        made=("host0/target0:0:0/0:0:0:0/block/sdb",),
    )
    tree.interface(
        dev,
        "1-1:1.1",
        "03",
        "01",
        "01",
        "usbhid",
        report=KEYBOARD,
        made=("0003:0951:1666.0002/input/input20",),
    )


def security_key(root):
    tree = Tree(root)
    dev = tree.device(
        tree.hub_dir, "1-2", "1050", "0407", strings=("Yubico", "YubiKey OTP+FIDO+CCID", "")
    )
    tree.interface(
        dev,
        "1-2:1.0",
        "03",
        "01",
        "01",
        "usbhid",
        report=KEYBOARD,
        made=("0003:1050:0407.0001/input/input21",),
    )
    tree.interface(dev, "1-2:1.1", "03", "00", "00", "usbhid", report=FIDO)
    tree.interface(dev, "1-2:1.2", "0b", "00", "00")


def phone_tethering(root):
    tree = Tree(root)
    dev = tree.device(
        tree.hub_dir,
        "1-3",
        "18d1",
        "4ee3",
        cls="ef",
        removable="unknown",
        strings=("Google", "Pixel 8", "SYNTHETIC3"),
    )
    tree.interface(dev, "1-3:1.0", "e0", "01", "03", "rndis_host", made=("net/usb0",))
    tree.interface(dev, "1-3:1.1", "0a", "00", "00", "rndis_host")


def hub(root):
    tree = Tree(root, authorized_default="0")
    hub_dev = tree.device(
        tree.hub_dir, "1-4", "05e3", "0608", cls="09", strings=("", "USB2.0 Hub", ""), maxchild=4
    )
    tree.interface(hub_dev, "1-4:1.0", "09", "00", "00", "hub")
    stick = tree.device(
        hub_dev, "1-4.1", "0781", "5567", strings=("SanDisk", "Cruzer Blade", "SYNTHETIC2")
    )
    tree.interface(
        stick,
        "1-4.1:1.0",
        "08",
        "06",
        "50",
        "usb-storage",
        made=("host1/target1:0:0/1:0:0:0/block/sdc",),
    )
    # Blocked, so the kernel never set up its parts. Its raw descriptors still list them: a disk
    # and a keyboard, and its name says it's a drive.
    descriptors = bytes.fromhex(
        "12010002000000401234567800010102030109022e00020100803209040000020806500007058102000200"
        "070502020002000904010001030101000921110100012241000705830308000a"
    )
    tree.device(
        hub_dev,
        "1-4.2",
        "1234",
        "5678",
        strings=("", "Flash Disk", ""),
        authorized="0",
        descriptors=descriptors,
    )
    # A mouse that isn't a boot mouse, and a "drive" with no storage part.
    mouse = tree.device(hub_dev, "1-4.3", "1209", "beef", strings=("", "USB Flash Drive", ""))
    tree.interface(
        mouse,
        "1-4.3:1.0",
        "03",
        "00",
        "00",
        "usbhid",
        report=MOUSE,
        made=("0003:1209:BEEF.0004/input/input30",),
    )


CASES = {
    "badusb": badusb,
    "security-key": security_key,
    "phone-tethering": phone_tethering,
    "hub": hub,
}

if __name__ == "__main__":
    for name, make in CASES.items():
        root = OUT / name / "sys"
        shutil.rmtree(root, ignore_errors=True)
        make(root)
