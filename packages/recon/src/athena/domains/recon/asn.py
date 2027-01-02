"""Who owns an internet address, from a local MaxMind-format (MMDB) file. Standard library only.

Decision 52: a small reader here, rather than a process per address or a new dependency. It reads
Fedora's `dbip-lite-asn` package (decision 53), which DB-IP.com licenses under CC BY 4.0, so every
place that shows a name from it also says "Owner names from DB-IP.com" (`CREDIT`).

The file comes from a system package, but it's still treated as input that could be wrong or
hostile. Every read is bounds-checked against the section it belongs to, the search tree is walked
at most once per address bit, nested values have a depth limit, and pointers and containers spend a
fixed budget, so a corrupt or looping file raises `MMDBError` instead of hanging or reading past its
end. The format is described at https://maxmind.github.io/MaxMind-DB/.

The lite data names some owners wrongly, so callers mark names as `likely`, never `certain`.
"""

import ipaddress
import struct
from datetime import UTC, datetime
from pathlib import Path

from athena.core import distro

CREDIT = "Owner names from DB-IP.com"
LICENCE = "DB-IP.com's IP to ASN Lite data, licensed under CC BY 4.0"
# Fedora's dbip-lite-asn package (checked with `rpm -ql dbip-lite-asn` on Fedora 45).
PATHS = (Path("/usr/share/GeoIP/dbip-asn-lite.mmdb"),)
# DB-IP's Lite owner package. Its name is only known on Fedora, where it was checked.
PACKAGE = "dbip-lite-asn"
PACKAGE_FAMILIES = ("fedora",)
# The real file is about 10 MB. Anything far bigger isn't the file Athena expects.
MAX_BYTES = 64 * 1024 * 1024
_MARKER = b"\xab\xcd\xefMaxMind.com"
_METADATA_SEARCH = 128 * 1024
_SEPARATOR = 16
_MAX_DEPTH = 16
# How many values one lookup may decode, pointers included. An owner record holds two.
_BUDGET = 4096


def install_argv() -> tuple[str, ...]:
    """The command that installs the owner data here, or () if Athena doesn't know the name."""
    machine = distro.current()
    if machine.family not in PACKAGE_FAMILIES:
        return ()
    return distro.command("install", PACKAGE, machine)


def install_hint() -> str:
    return distro.install_hint(PACKAGE, families=PACKAGE_FAMILIES)


def upgrade_hint() -> str:
    machine = distro.current()
    text = (
        distro.command_text("upgrade", PACKAGE, machine)
        if machine.family in PACKAGE_FAMILIES
        else ""
    )
    return text or f"upgrade {PACKAGE} with your package manager"


class MMDBError(ValueError):
    """The file isn't a database Athena can read safely."""


class _Decoder:
    """Decodes the MMDB data format from one bounded slice of the file."""

    def __init__(self, buffer: bytes, start: int, end: int, pointer_base: int) -> None:
        self.buffer = buffer
        self.start = start
        self.end = end
        self.pointer_base = pointer_base
        self.budget = _BUDGET

    def _take(self, offset: int, size: int) -> bytes:
        if size < 0 or offset < self.start or offset + size > self.end:
            raise MMDBError("a value runs past the end of its section")
        return self.buffer[offset : offset + size]

    def _spend(self, count: int = 1) -> None:
        self.budget -= count
        if self.budget < 0:
            raise MMDBError("a value is too large or loops back on itself")

    def decode(self, offset: int, depth: int = 0) -> tuple[object, int]:
        """The value at `offset`, and the offset just after it."""
        if depth > _MAX_DEPTH:
            raise MMDBError("values are nested too deeply")
        self._spend()
        control = self._take(offset, 1)[0]
        offset += 1
        kind = control >> 5
        if kind == 1:
            return self._pointer(control, offset, depth)
        if kind == 0:
            kind = 7 + self._take(offset, 1)[0]
            offset += 1
            if kind < 8 or kind > 15:
                raise MMDBError("unknown value type")
        size = control & 0x1F
        if size >= 29:
            extra = size - 28
            raw = int.from_bytes(self._take(offset, extra), "big")
            offset += extra
            size = (29, 285, 65821)[extra - 1] + raw
        return self._value(kind, size, offset, depth)

    def _pointer(self, control: int, offset: int, depth: int) -> tuple[object, int]:
        length = ((control >> 3) & 0x3) + 1
        raw = int.from_bytes(self._take(offset, length), "big")
        low = control & 0x7
        target = {
            1: (low << 8) | raw,
            2: ((low << 16) | raw) + 2048,
            3: ((low << 24) | raw) + 526336,
            4: raw,
        }[length]
        value, _ = self.decode(self.pointer_base + target, depth + 1)
        return value, offset + length

    def _value(self, kind: int, size: int, offset: int, depth: int) -> tuple[object, int]:
        if kind == 2:  # UTF-8 string
            return self._take(offset, size).decode("utf-8", "replace"), offset + size
        if kind == 4:  # bytes
            return self._take(offset, size), offset + size
        if kind == 3:  # double
            if size != 8:
                raise MMDBError("a double has the wrong size")
            return struct.unpack(">d", self._take(offset, 8))[0], offset + 8
        if kind == 15:  # float
            if size != 4:
                raise MMDBError("a float has the wrong size")
            return struct.unpack(">f", self._take(offset, 4))[0], offset + 4
        if kind in (5, 6, 9, 10):  # unsigned integers of 16, 32, 64 and 128 bits
            limit = {5: 2, 6: 4, 9: 8, 10: 16}[kind]
            if size > limit:
                raise MMDBError("an integer is too long")
            return int.from_bytes(self._take(offset, size), "big"), offset + size
        if kind == 8:  # int32
            if size > 4:
                raise MMDBError("an integer is too long")
            raw = self._take(offset, size).rjust(4, b"\0")
            return struct.unpack(">i", raw)[0], offset + size
        if kind == 14:  # boolean: the size is the value
            if size > 1:
                raise MMDBError("a boolean isn't 0 or 1")
            return bool(size), offset
        if kind == 7:  # map
            self._room(size, offset)
            found = {}
            for _ in range(size):
                key, offset = self.decode(offset, depth + 1)
                if not isinstance(key, str):
                    raise MMDBError("a map key isn't text")
                found[key], offset = self.decode(offset, depth + 1)
            return found, offset
        if kind == 11:  # array
            self._room(size, offset)
            items = []
            for _ in range(size):
                item, offset = self.decode(offset, depth + 1)
                items.append(item)
            return items, offset
        raise MMDBError("a value type that doesn't belong in the data")

    def _room(self, count: int, offset: int) -> None:
        """Every item takes at least one byte, so a count bigger than what's left is a lie."""
        if count > self.end - offset:
            raise MMDBError("a container claims more items than the file holds")
        self._spend(count)


class Reader:
    """An MMDB file held in memory. `get` looks up one address."""

    def __init__(self, buffer: bytes) -> None:
        if len(buffer) > MAX_BYTES:
            raise MMDBError("the file is far bigger than an owner database should be")
        self.buffer = buffer
        found = buffer.rfind(_MARKER, max(0, len(buffer) - _METADATA_SEARCH))
        if found < 0:
            raise MMDBError("it isn't an MMDB file")
        meta_start = found + len(_MARKER)
        metadata, _ = _Decoder(buffer, meta_start, len(buffer), meta_start).decode(meta_start)
        if not isinstance(metadata, dict):
            raise MMDBError("its description isn't readable")
        self.metadata = metadata
        self.node_count = _whole(metadata.get("node_count"))
        self.record_size = metadata.get("record_size")
        self.ip_version = metadata.get("ip_version")
        if not _exact(self.record_size, (24, 28, 32)) or not _exact(self.ip_version, (4, 6)):
            raise MMDBError("its search tree has a shape Athena doesn't know")
        self.node_bytes = self.record_size // 4
        self.tree_size = self.node_count * self.node_bytes
        self.data_start = self.tree_size + _SEPARATOR
        self.data_end = found
        if self.node_count < 1 or self.data_start > self.data_end:
            raise MMDBError("its search tree is larger than the file")
        self._ipv4_start = self._find_ipv4_start()

    def _record(self, node: int, bit: int) -> int:
        if not 0 <= node < self.node_count:
            raise MMDBError("the search tree points outside itself")
        base = node * self.node_bytes
        raw = self.buffer[base : base + self.node_bytes]
        if len(raw) != self.node_bytes:
            raise MMDBError("the search tree is cut short")
        if self.record_size == 24:
            return int.from_bytes(raw[3:6] if bit else raw[0:3], "big")
        if self.record_size == 32:
            return int.from_bytes(raw[4:8] if bit else raw[0:4], "big")
        if bit:
            return ((raw[3] & 0x0F) << 24) | int.from_bytes(raw[4:7], "big")
        return ((raw[3] & 0xF0) << 20) | int.from_bytes(raw[0:3], "big")

    def _find_ipv4_start(self) -> int:
        """IPv4 addresses sit under the first 96 zero bits of an IPv6 tree."""
        if self.ip_version == 4:
            return 0
        node = 0
        for _ in range(96):
            if node >= self.node_count:
                break
            node = self._record(node, 0)
        return node

    def get(self, address: str) -> object | None:
        """The record for an address, or None if the file has nothing for it."""
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return None
        if parsed.version == 6 and self.ip_version == 4:
            return None
        bits = parsed.max_prefixlen
        number = int(parsed)
        node = self._ipv4_start if parsed.version == 4 else 0
        # One step per bit at most, so a tree that points back on itself still ends.
        for index in range(bits):
            if node >= self.node_count:
                break
            node = self._record(node, (number >> (bits - 1 - index)) & 1)
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise MMDBError("the search tree is deeper than an address")
        offset = node - self.node_count - _SEPARATOR
        if offset < 0:
            raise MMDBError("the search tree points into the separator")
        decoder = _Decoder(self.buffer, self.data_start, self.data_end, self.data_start)
        value, _ = decoder.decode(self.data_start + offset)
        return value

    def built(self) -> str:
        """When the data was built, as a date, or "" if it doesn't say."""
        epoch = self.metadata.get("build_epoch")
        # Up to the year 6000 or so, so a corrupt value can't overflow the date.
        if type(epoch) is not int or not 0 < epoch < 2**37:
            return ""
        return datetime.fromtimestamp(epoch, UTC).date().isoformat()


def _exact(value: object, allowed: tuple[int, ...]) -> bool:
    """One of the allowed whole numbers, and not a float or bool that compares equal to one."""
    return type(value) is int and value in allowed


def _whole(value: object) -> int:
    if type(value) is not int or value < 0:
        raise MMDBError("its node count isn't a number")
    return value


def owner(reader: Reader, address: str) -> tuple[int | None, str]:
    """An address's autonomous system number and its owner's name, or (None, "") if unknown."""
    record = reader.get(address)
    if not isinstance(record, dict):
        return None, ""
    number = record.get("autonomous_system_number")
    name = record.get("autonomous_system_organization")
    return (
        number if isinstance(number, int) else None,
        name.strip()[:200] if isinstance(name, str) else "",
    )


_cache: dict[tuple, Reader] = {}


def open_database(paths: tuple[Path, ...] = PATHS) -> tuple[Reader | None, str]:
    """The first owner database found, and "" or why none could be used.

    Only an ASN database is accepted. Fedora also ships city files beside it, one of them from
    2019, and the plan says never to guess where a server is.
    """
    for path in paths:
        try:
            info = path.stat()
        except OSError:
            continue
        if info.st_size > MAX_BYTES:
            return None, f"{path} is too large to be an owner database"
        key = (str(path), info.st_size, info.st_mtime_ns)
        if key not in _cache:
            try:
                reader = Reader(path.read_bytes())
            except (OSError, MMDBError) as exc:
                return None, f"{path} couldn't be read: {exc}"
            kind = str(reader.metadata.get("database_type", ""))
            if "ASN" not in kind.upper():
                return None, f"{path} isn't an owner (ASN) database"
            _cache.clear()
            _cache[key] = reader
        return _cache[key], ""
    return None, "missing"
