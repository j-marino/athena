"""Fixtures for recon's tests: the outputs recorded from a real machine.

The fixtures were recorded from a real Fedora 45 KDE laptop by `scripts/record_recon_fixtures.py`,
with other people's identifiers replaced (its docstring lists how). `fixtures/commands/NAME` is a
probe's output and `NAME.exit` its exit code. `fixtures/sys` is a copy of the sysfs USB tree, with
its links, for a collector's `sys_root`. `fixtures/files` holds plain file reads.

Tests run with `--import-mode=importlib`, so use these as pytest fixtures rather than importing
this file.
"""

import ipaddress
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def no_real_mounts(tmp_path, monkeypatch):
    """An empty mount list, so a stick mounted on the real machine never changes a test."""
    from athena.domains.recon import mounts

    proc = tmp_path / "no-mounts-proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self" / "mountinfo").write_text("")
    monkeypatch.setattr(mounts, "PROC_ROOT", proc)
    return proc


@pytest.fixture
def recon_fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def sys_root() -> Path:
    """A copy of /sys with this machine's USB tree, for a collector's `sys_root`."""
    return FIXTURES / "sys"


@pytest.fixture
def command_output():
    """A recorded probe's output, by its file name, like `ss-tunae.txt`."""

    def read(name: str) -> str:
        return (FIXTURES / "commands" / name).read_text()

    return read


@pytest.fixture
def probe_source(command_output):
    """A recorded probe, shaped like a source in a snapshot: argv, exit code, failure, stdout."""

    def source(name: str, argv: tuple[str, ...]) -> dict:
        code = int((FIXTURES / "commands" / f"{name}.exit").read_text())
        return {
            "argv": list(argv),
            "exit_code": code,
            "failure": "" if code == 0 else "failed",
            "stdout": command_output(name),
            "truncated": False,
        }

    return source


def _mmdb_header(kind: int, size: int) -> bytes:
    first, extended = (kind << 5, b"") if kind <= 7 else (0, bytes([kind - 7]))
    if size < 29:
        return bytes([first | size]) + extended
    if size < 285:
        return bytes([first | 29]) + extended + bytes([size - 29])
    if size < 65821:
        return bytes([first | 30]) + extended + (size - 285).to_bytes(2, "big")
    return bytes([first | 31]) + extended + (size - 65821).to_bytes(3, "big")


def mmdb_encode(value) -> bytes:
    """One value in the MMDB data format: maps, text, lists, booleans and whole numbers."""
    if isinstance(value, bool):
        return _mmdb_header(14, int(value))
    if isinstance(value, int):
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return _mmdb_header(6 if value < 2**32 else 9, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode()
        return _mmdb_header(2, len(raw)) + raw
    if isinstance(value, list):
        return _mmdb_header(11, len(value)) + b"".join(map(mmdb_encode, value))
    body = b"".join(mmdb_encode(k) + mmdb_encode(v) for k, v in value.items())
    return _mmdb_header(7, len(value)) + body


def build_mmdb(networks: dict[str, dict], record_size: int = 24, ip_version: int = 6) -> bytes:
    """A small MMDB file holding `networks`, written the way the format's spec describes.

    For recon's owner reader (R3). IPv4 networks in an IPv6 tree sit under ::/96, as in real files.
    """
    nodes: list[list] = [[None, None]]
    data = b""
    for text, record in networks.items():
        network = ipaddress.ip_network(text)
        number, prefix = int(network.network_address), network.prefixlen
        bits = 128 if ip_version == 6 else 32
        lead = bits - network.max_prefixlen  # 96 zero bits for IPv4 in an IPv6 tree.
        offset = len(data)
        data += mmdb_encode(record)
        node = 0
        for index in range(lead + prefix):
            bit = (number >> (bits - 1 - index)) & 1 if index >= lead else 0
            if index == lead + prefix - 1:
                nodes[node][bit] = ("data", offset)
            else:
                if not isinstance(nodes[node][bit], int):
                    nodes.append([None, None])
                    nodes[node][bit] = len(nodes) - 1
                node = nodes[node][bit]
    count = len(nodes)

    def value(child) -> int:
        if child is None:
            return count
        if isinstance(child, tuple):
            return count + 16 + child[1]
        return child

    tree = b""
    for left, right in nodes:
        a, b = value(left), value(right)
        if record_size == 24:
            tree += a.to_bytes(3, "big") + b.to_bytes(3, "big")
        elif record_size == 32:
            tree += a.to_bytes(4, "big") + b.to_bytes(4, "big")
        else:
            middle = (((a >> 24) & 0xF) << 4) | ((b >> 24) & 0xF)
            tree += (a & 0xFFFFFF).to_bytes(3, "big") + bytes([middle])
            tree += (b & 0xFFFFFF).to_bytes(3, "big")
    metadata = {
        "node_count": count,
        "record_size": record_size,
        "ip_version": ip_version,
        "database_type": "Test-ASN",
        "languages": ["en"],
        "binary_format_major_version": 2,
        "binary_format_minor_version": 0,
        "build_epoch": 1761955200,  # 2025-11-01
        "description": {"en": "A test file"},
    }
    return tree + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + mmdb_encode(metadata)


@pytest.fixture
def mmdb():
    """Builds a small MMDB file: `mmdb({"203.0.113.0/24": {...}}, record_size=24)` gives bytes."""
    return build_mmdb


@pytest.fixture
def owner_db(tmp_path) -> Path:
    """An owner database naming two of the documentation ranges the recorded fixtures use."""
    path = tmp_path / "asn.mmdb"
    path.write_bytes(
        build_mmdb(
            {
                "203.0.113.0/25": {
                    "autonomous_system_number": 64500,
                    "autonomous_system_organization": "Example Hosting",
                },
                "2001:db8:ff00::/40": {
                    "autonomous_system_number": 64501,
                    "autonomous_system_organization": "Example Six",
                },
            }
        )
    )
    return path
