"""`athena recon usb`: the hardware section through the CLI, as text and JSON."""

import functools
import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.contract import SCHEMA
from athena.core.registry import discover
from athena.domains.recon import hardware
from athena.safety import probe
from athena.safety.probe import ProbeResult

runner = CliRunner()
SYNTHETIC = Path(__file__).parent / "fixtures" / "synthetic"


@pytest.fixture
def reads(monkeypatch, tmp_path, recon_fixtures):
    """Point the hardware section at a sysfs tree, with nothing else answering."""

    def use(sys_root: Path) -> None:
        proc = tmp_path / "proc" / "bus" / "input"
        proc.mkdir(parents=True, exist_ok=True)
        shutil.copy(recon_fixtures / "files" / "proc-bus-input-devices.txt", proc / "devices")
        monkeypatch.setenv("XDG_CURRENT_DESKTOP", "KDE")
        monkeypatch.setattr(
            probe, "run", lambda argv, timeout=None: ProbeResult(argv, failure="missing_program")
        )
        monkeypatch.setattr(
            hardware,
            "collect",
            functools.partial(
                hardware.collect, sys_root, (SYNTHETIC / "usb.ids",), tmp_path / "proc"
            ),
        )
        hardware.forget_cache()

    yield use
    hardware.forget_cache()


def test_json_lists_findings_and_what_was_not_checked(reads):
    reads(SYNTHETIC / "badusb" / "sys")
    result = runner.invoke(build_app(discover()), ["recon", "usb", "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["schema"] == SCHEMA and data["command"]["name"] == "usb"
    found = {finding["rule"] for finding in data["findings"]}
    assert {"recon.usb.storage_and_keyboard", "recon.usb.attached"} <= found
    checks = {check["id"]: check["status"] for check in data["checks"]}
    assert checks["recon.hardware.usb_devices"] == "ran"
    assert checks["recon.hardware.usbguard"] == "skipped"
    assert data["status"] == "partial"


def test_text_says_what_it_saw_and_what_it_could_not_check(reads):
    reads(SYNTHETIC / "badusb" / "sys")
    text = runner.invoke(build_app(discover()), ["recon", "usb"]).stdout
    assert "A drive that can also type" in text and "Saw: " in text
    assert "couldn't check." in text.splitlines()[0]
    assert "UNKNOWN  Whether USBGuard is on" in text
    assert "systemctl isn't installed" in " ".join(text.split())
    assert "athena recon usb found" in text


def test_a_saved_snapshot_reads_the_same(reads, tmp_path):
    reads(SYNTHETIC / "hub" / "sys")
    saved = tmp_path / "snap.json"
    app = build_app(discover())
    first = runner.invoke(app, ["recon", "--json", "--stable", "--save-snapshot", str(saved)])
    assert first.exit_code == 0
    again = runner.invoke(
        app, ["recon", "usb", "--json", "--stable", "--from-snapshot", str(saved)]
    )
    rules = sorted(finding["rule"] for finding in json.loads(again.stdout)["findings"])
    assert "recon.usb.name_says_drive" in rules
    assert "SYNTHETIC" not in saved.read_text()


def test_the_help_says_what_it_does():
    result = runner.invoke(build_app(discover()), ["recon", "usb", "--help"])
    assert 'a "stick" that can also type' in " ".join(result.stdout.split())
