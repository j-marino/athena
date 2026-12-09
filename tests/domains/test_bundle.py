import json
import os
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.system.overview import bundle, collect

runner = CliRunner()
PLANTED = [
    "PLANTEDUSER",
    "PLANTEDNETWORK",
    "PLANTEDHOST",
    "192.168.55.7",
    "AA:BB:CC:DD:EE:FF",
    "fd00:1234:5678::9",
    "planted@example.invalid",
    "PLANTEDKEYCOMMENT",
    "SHA256:plantedfingerprint",
    "PLANTEDOTHERUSER",
    "hunter2hunter2",
    "PLANTEDFAILEDLOGIN",
]


def snapshot():
    base = {name: "" for name in collect.COMMANDS}
    base.update(
        passwd="root:x:0:0::/root:/bin/bash\nPLANTEDUSER:x:1000:1000::/home/PLANTEDUSER:/bin/bash\n"
        "PLANTEDOTHERUSER:x:1001:1001::/home/o:/bin/bash\n",
        group="wheel:x:10:PLANTEDUSER\n",
        connections="PLANTEDNETWORK:802-11-wireless:w:activated\n",
        wifi="*:WPA2\n",
        routes='[{"gateway":"192.168.55.7","dev":"w"}]',
        who="PLANTEDUSER tty2 2026-12-09 (192.168.55.7)\n",
        dns="Link 2: fd00:1234:5678::9\n",
        log_ssh="Failed password for PLANTEDFAILEDLOGIN from 192.168.55.7 port 1 ssh2\n",
        ssh_active="active\n",
        ssh_enabled="enabled\n",
        firewall_state="running\n",
        firewall_services="ssh\n",
        failed_user='[{"unit":"x@AA:BB:CC:DD:EE:FF.service"}]',
        selinux="Enforcing\n",
    )
    return {
        "schema": collect.SNAPSHOT_SCHEMA,
        "kind": "overview",
        "collected_at": "2026-12-09T12:00:00+00:00",
        "host": {"os_id": "fedora"},
        "user": "PLANTEDUSER",
        "sources": {
            name: {"argv": [], "exit_code": 0, "failure": "", "stdout": text}
            for name, text in base.items()
        },
        "files": {"nsswitch": "passwd: files", "meminfo": "owner planted@example.invalid\n"},
        "packages": {"cache_updated": "", "sources": {}},
        "authorized_keys": [
            {
                "type": "ssh-ed25519",
                "fingerprint": "SHA256:plantedfingerprint",
                "comment": "PLANTEDKEYCOMMENT",
                "options": "",
            }
        ],
        "screen_lock": "password=hunter2hunter2",
        "backup_tools": [],
        "trusted_networks": ["PLANTEDNETWORK"],
        "root": None,
    }


@pytest.mark.parametrize("secret", PLANTED)
def test_nothing_personal_reaches_the_bundle(secret):
    assert secret not in json.dumps(bundle.build(snapshot()))


def test_your_real_home_and_machine_name_are_removed(monkeypatch):
    monkeypatch.setattr(bundle.platform, "node", lambda: "PLANTEDHOST")
    snap = snapshot()
    snap["sources"]["dns"]["stdout"] = f"on PLANTEDHOST in {Path.home()}/x"
    text = json.dumps(bundle.build(snap))
    assert "PLANTEDHOST" not in text and str(Path.home()) not in text


def test_it_still_says_what_is_wrong():
    data = bundle.build(snapshot())
    assert data["schema"] == bundle.SCHEMA
    assert any(f["rule"] == "ssh.reachable" for f in data["report"]["findings"])
    assert data["sources"]["passwd"]["stdout"] == "(left out)"
    assert data["athena"]["parts"]


def test_it_is_private_and_never_overwrites(tmp_path):
    file = tmp_path / "b.json"
    bundle.write(file, snapshot())
    assert stat.S_IMODE(os.stat(file).st_mode) == 0o600
    with pytest.raises(FileExistsError):
        bundle.write(file, snapshot())


def test_it_will_not_follow_a_link(tmp_path):
    target = tmp_path / "target"
    target.write_text("safe")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(OSError):
        bundle.write(link, snapshot())
    assert target.read_text() == "safe"


def test_the_command_refuses_to_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(collect, "collect", snapshot)
    file = tmp_path / "b.json"
    file.write_text("mine")
    app = build_app(discover())
    assert runner.invoke(app, ["debug-bundle", "-o", str(file)]).exit_code == 1
    assert file.read_text() == "mine"


def test_doctor_reports_on_athena_itself():
    app = build_app(discover())
    assert "Sandbox:" in runner.invoke(app, ["doctor"]).stdout
    data = json.loads(runner.invoke(app, ["doctor", "--json"]).stdout)["data"]
    assert "linux" in data["parts"] and data["part_failures"] == {}
