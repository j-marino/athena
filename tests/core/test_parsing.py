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


def test_ss_sockets_read_units_owners_and_processes():
    text = (
        "tcp LISTEN 0 511 [::]:6379 [::]:* uid:964 ino:6819 sk:302c "
        "cgroup:/system.slice/valkey.service v6only:1 <->\n"
        "tcp LISTEN 0 128 0.0.0.0:33001 0.0.0.0:* ino:3812 sk:3014 "
        "cgroup:/system.slice/sshd.service <->\n"
        'udp ESTAB 0 0 192.168.1.159%wlp2s0:68 192.168.1.254:67 users:(("NetworkManager",pid=1,'
        "fd=2))\n"
        "tcp ESTAB 0 0 10.0.0.2:5 10.0.0.1:443 uid:1000 ino:9 sk:1 cgroup:/user.slice/user-1000"
        ".slice/user@1000.service/app.slice/app-org.kde.konsole-7161.scope/tab(7242).scope <->\n"
        "tcp TIME-WAIT 0 0 127.0.0.1:1 127.0.0.1:2 timer:(timewait,36sec,0) ino:0 sk:2\n"
        "garbage line\n"
        "tcp NOTASTATE 0 0 a b\n"
    )
    valkey, sshd, dhcp, tab, closing = parsing.ss_sockets(text)
    assert valkey["local"] == ("::", "", "6379") and valkey["uid"] == 964
    assert valkey["unit"] == "valkey.service" and valkey["peer"] == ("::", "", "*")
    assert sshd["uid"] is None and sshd["inode"] == 3812  # ss prints no uid for root.
    assert dhcp["local"] == ("192.168.1.159", "wlp2s0", "68")
    assert dhcp["process"] == "NetworkManager"
    assert tab["unit"] == "app-org.kde.konsole-7161.scope"
    assert closing["inode"] == 0 and closing["unit"] == ""


def test_systemd_unit_skips_slices_and_refuses_odd_names():
    assert parsing.systemd_unit("/system.slice/system-cups.slice/cups.service") == "cups.service"
    assert parsing.systemd_unit("/user.slice/user-1000.slice/user@1000.service") == (
        "user@1000.service"
    )
    assert parsing.systemd_unit("/system.slice/a;rm -rf.service") == ""
    assert parsing.systemd_unit("") == ""
    assert parsing.every_address("*") and parsing.every_address("::")
    assert not parsing.every_address("127.0.0.1")
