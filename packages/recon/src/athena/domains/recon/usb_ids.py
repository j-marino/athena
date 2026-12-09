"""Plain names for USB vendor and product ids, from the system's `usb.ids` file.

`usb.ids` is the list `lsusb` uses, shipped by `hwdata` on Fedora and by `usbutils` elsewhere.
Reading it directly needs no program. The ids a device reports are only what it claims, so a name
from here says what the device says it is, never what it really is.

The file is about 700 KB. Only the ids asked for are kept, and the answer is cached by the file's
path and change time, so the Recon page can re-read devices every 2 seconds for almost nothing.
"""

import functools
import re
from pathlib import Path

PATHS = (
    Path("/usr/share/hwdata/usb.ids"),
    Path("/usr/share/misc/usb.ids"),
    Path("/usr/share/usb.ids"),
    Path("/var/lib/usbutils/usb.ids"),
)
MAX_BYTES = 8 * 1024 * 1024
_VENDOR = re.compile(r"^([0-9a-f]{4})\s+(.+)$")
_PRODUCT = re.compile(r"^\t([0-9a-f]{4})\s+(.+)$")


def find(paths: tuple[Path, ...] = PATHS) -> Path | None:
    """The first `usb.ids` file that exists, or None."""
    for path in paths:
        if path.is_file():
            return path
    return None


def names(path: Path, wanted: frozenset[tuple[str, str]]) -> dict[str, dict[str, str]]:
    """Vendor and product names for the wanted (vendor, product) ids, as lowercase hex.

    Returns {"vvvv:pppp": {"vendor": name, "product": name}}, with an empty string for a name the
    file doesn't have. Ids not in the file at all get two empty strings. Raises OSError if the file
    can't be read.
    """
    stat = path.stat()
    cached = _names(str(path), stat.st_mtime_ns, stat.st_size, wanted)
    return {key: dict(value) for key, value in cached}


@functools.lru_cache(maxsize=8)
def _names(
    path: str, mtime: int, size: int, wanted: frozenset[tuple[str, str]]
) -> tuple[tuple[str, dict[str, str]], ...]:
    vendors = {vendor for vendor, _ in wanted}
    found_vendor: dict[str, str] = {}
    found_product: dict[tuple[str, str], str] = {}
    with open(path, "rb") as handle:
        text = handle.read(MAX_BYTES).decode("utf-8", "replace")
    current = ""
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("C ") or line.startswith("AT "):
            # The vendor list is over: the rest of the file is classes and other tables.
            break
        vendor = _VENDOR.match(line)
        if vendor:
            current = vendor.group(1) if vendor.group(1) in vendors else ""
            if current:
                found_vendor[current] = vendor.group(2).strip()
            continue
        if current:
            product = _PRODUCT.match(line)
            if product and (current, product.group(1)) in wanted:
                found_product[(current, product.group(1))] = product.group(2).strip()
    return tuple(
        (
            f"{vendor}:{product}",
            {
                "vendor": found_vendor.get(vendor, ""),
                "product": found_product.get((vendor, product), ""),
            },
        )
        for vendor, product in sorted(wanted)
    )
