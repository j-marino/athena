"""The shared parsers that the overview and recon both use."""

from athena.core import parsing


def test_nmcli_fields_keep_escaped_colons_inside_a_value():
    fields = parsing.nmcli_fields(r"Cafe\: Free:802-11-wireless:wlp2s0:activated")
    assert fields == [r"Cafe\: Free", "802-11-wireless", "wlp2s0", "activated"]
    assert parsing.nmcli_unescape(fields[0]) == "Cafe: Free"


def test_json_or_gives_the_default_for_anything_else():
    assert parsing.json_or('[{"dst": "default"}]', []) == [{"dst": "default"}]
    assert parsing.json_or("not json", []) == []


def test_ss_listening_leaves_out_loopback():
    text = (
        "tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:*\n"
        "tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:*\n"
        "tcp LISTEN 0 4096 [::1]:5432 [::]:*\n"
        "tcp LISTEN 0 511 [::]:6379 [::]:*\n"
        "short line\n"
    )
    assert parsing.ss_listening(text) == [("tcp", "0.0.0.0", "6379"), ("tcp", "[::]", "6379")]
