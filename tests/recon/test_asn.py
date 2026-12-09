"""The owner database reader (decision 52): right answers, and clean failures on bad files."""

import random
import time

import pytest

from athena.domains.recon import asn

OWNERS = {
    "203.0.113.0/25": {
        "autonomous_system_number": 64500,
        "autonomous_system_organization": "Example Hosting",
    },
    "198.51.100.7/32": {
        "autonomous_system_number": 64502,
        "autonomous_system_organization": "Ünïcode Networks",
    },
    "2001:db8:ff00::/40": {
        "autonomous_system_number": 64501,
        "autonomous_system_organization": "Example Six",
    },
}


@pytest.mark.parametrize("record_size", [24, 28, 32])
def test_it_finds_owners_in_a_small_file(mmdb, record_size):
    reader = asn.Reader(mmdb(OWNERS, record_size=record_size))
    assert asn.owner(reader, "203.0.113.9") == (64500, "Example Hosting")
    assert asn.owner(reader, "203.0.113.127") == (64500, "Example Hosting")
    assert asn.owner(reader, "203.0.113.128") == (None, "")
    assert asn.owner(reader, "198.51.100.7") == (64502, "Ünïcode Networks")
    assert asn.owner(reader, "198.51.100.8") == (None, "")
    assert asn.owner(reader, "2001:db8:ff00::1") == (64501, "Example Six")
    assert asn.owner(reader, "2001:db8:ff01::1") == (64501, "Example Six")
    assert asn.owner(reader, "2001:db8:1::1") == (None, "")
    assert asn.owner(reader, "not an address") == (None, "")
    assert reader.built() == "2025-11-01"


def test_an_ipv4_file_answers_ipv4_only(mmdb):
    reader = asn.Reader(mmdb({"203.0.113.0/24": OWNERS["203.0.113.0/25"]}, ip_version=4))
    assert asn.owner(reader, "203.0.113.200")[1] == "Example Hosting"
    assert asn.owner(reader, "2001:db8::1") == (None, "")


def test_only_an_owner_database_is_used(tmp_path, mmdb):
    city = tmp_path / "city.mmdb"
    data = mmdb(OWNERS).replace(b"Test-ASN", b"Test-CTY")
    city.write_bytes(data)
    reader, why = asn.open_database((city,))
    assert reader is None and "isn't an owner" in why
    assert asn.open_database((tmp_path / "missing.mmdb",)) == (None, "missing")
    junk = tmp_path / "junk.mmdb"
    junk.write_bytes(b"not a database at all")
    reader, why = asn.open_database((junk,))
    assert reader is None and "couldn't be read" in why


def _must_fail_cleanly(data: bytes) -> None:
    """Either it works, or it raises MMDBError. Nothing else, and never slowly."""
    started = time.monotonic()
    try:
        reader = asn.Reader(data)
        for address in ("203.0.113.9", "198.51.100.7", "2001:db8:ff00::1", "10.0.0.1", "::"):
            asn.owner(reader, address)
        reader.built()
    except asn.MMDBError:
        pass
    assert time.monotonic() - started < 1


def test_a_cut_short_file_fails_cleanly(mmdb):
    data = mmdb(OWNERS)
    for length in range(len(data)):
        _must_fail_cleanly(data[:length])


@pytest.mark.parametrize("record_size", [24, 28, 32])
def test_a_corrupt_file_fails_cleanly(mmdb, record_size):
    data = mmdb(OWNERS, record_size=record_size)
    chance = random.Random(f"athena-mmdb-{record_size}")
    for _ in range(1500):
        broken = bytearray(data)
        for _ in range(chance.randint(1, 4)):
            broken[chance.randrange(len(broken))] = chance.randrange(256)
        _must_fail_cleanly(bytes(broken))


def _with_record(mmdb, raw: bytes) -> bytes:
    """A one-network file whose record is replaced with raw bytes of the same length or less."""
    data = bytearray(mmdb({"203.0.113.0/24": {"x": "A" * 60}}))
    start = asn.Reader(bytes(data)).data_start
    assert len(raw) <= 60
    data[start : start + len(raw)] = raw
    return bytes(data)


def test_a_pointer_to_itself_stops(mmdb):
    # A pointer (type 1, size bits 0) to offset 0 of the data, which is the pointer itself.
    data = _with_record(mmdb, b"\x20\x00")
    with pytest.raises(asn.MMDBError):
        asn.Reader(data).get("203.0.113.1")


def test_a_map_claiming_more_than_the_file_holds_stops(mmdb):
    # A map whose size says 16 million entries.
    data = _with_record(mmdb, b"\xff\xff\xff\xff")
    with pytest.raises(asn.MMDBError):
        asn.Reader(data).get("203.0.113.1")


def test_deep_nesting_stops(mmdb):
    # Arrays of one array, deeper than the limit.
    data = _with_record(mmdb, b"\x01\x04" * 20)
    with pytest.raises(asn.MMDBError):
        asn.Reader(data).get("203.0.113.1")


def test_a_tree_that_points_back_on_itself_ends(mmdb):
    # Every record points at node 0, so a walk would loop forever without the per-bit limit.
    data = bytearray(mmdb(OWNERS))
    reader = asn.Reader(bytes(data))
    for node in range(reader.node_count):
        data[node * 6 : node * 6 + 6] = bytes(6)
    with pytest.raises(asn.MMDBError):
        asn.Reader(bytes(data)).get("203.0.113.1")


def test_a_far_too_big_file_is_refused(tmp_path, monkeypatch):
    big = tmp_path / "big.mmdb"
    big.write_bytes(b"x" * 100)
    monkeypatch.setattr(asn, "MAX_BYTES", 50)
    reader, why = asn.open_database((big,))
    assert reader is None and "too large" in why


@pytest.mark.skipif(not asn.PATHS[0].exists(), reason="Fedora's dbip-lite-asn isn't installed")
def test_the_real_file_names_well_known_owners():
    reader, why = asn.open_database()
    assert reader is not None, why
    assert "ASN" in reader.metadata["database_type"]
    assert asn.owner(reader, "1.1.1.1")[0] == 13335
    assert "Google" in asn.owner(reader, "8.8.8.8")[1]
    assert asn.owner(reader, "2606:4700:4700::1111")[0] == 13335
    assert asn.owner(reader, "192.168.1.1") == (None, "")
