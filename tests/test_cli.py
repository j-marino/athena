import json

from PIL import Image
from typer.testing import CliRunner

from athena import cli
from athena.capture import CaptureError

runner = CliRunner()


def test_scan_reports_qr_as_json(tmp_path, qr_image):
    path = tmp_path / "qr.png"
    qr_image("from a file").save(path)
    result = runner.invoke(cli.app, ["scan", str(path), "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["qr"]["text"] == "from a file"


def test_scan_missing_file_fails(tmp_path):
    result = runner.invoke(cli.app, ["scan", str(tmp_path / "absent.png")])
    assert result.exit_code == 1


def test_scan_does_not_interpret_markup(tmp_path, qr_image):
    path = tmp_path / "qr.png"
    qr_image("[red]literal[/red]").save(path)
    result = runner.invoke(cli.app, ["scan", str(path)])
    assert "[red]literal[/red]" in result.stdout


def test_capture_saves_only_when_asked(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "capture_fullscreen", lambda on_slow: Image.new("RGB", (8, 8)))
    target = tmp_path / "out.png"
    result = runner.invoke(cli.app, ["capture", "--no-ocr", "--save", str(target)])
    assert result.exit_code == 0
    assert target.exists()


def test_capture_failure_exits_nonzero(monkeypatch):
    def fail(on_slow):
        raise CaptureError("portal gone")

    monkeypatch.setattr(cli, "capture_fullscreen", fail)
    result = runner.invoke(cli.app, ["capture"])
    assert result.exit_code == 1
