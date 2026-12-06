import json

from PIL import Image
from typer.testing import CliRunner

from athena.tools.screen import cli
from athena.tools.screen.capture import CaptureError

runner = CliRunner()


def test_scan_reports_qr_as_json(tmp_path, qr_image):
    path = tmp_path / "qr.png"
    qr_image("from a file").save(path)
    result = runner.invoke(cli.app, ["scan", str(path), "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["qr"]["text"] == "from a file"


def test_text_is_only_extracted_with_flag(monkeypatch, tmp_path, qr_image):
    monkeypatch.setattr("athena.tools.screen.pipeline.extract_text", lambda _image: "words")
    path = tmp_path / "qr.png"
    qr_image("code").save(path)
    without = runner.invoke(cli.app, ["scan", str(path), "--json"])
    assert json.loads(without.stdout)["text"] is None
    with_flag = runner.invoke(cli.app, ["scan", str(path), "--json", "--ocr"])
    assert json.loads(with_flag.stdout)["text"] == "words"


def test_snip_analyzes_only_the_selected_region(monkeypatch, tmp_path, qr_image):
    code = qr_image("in the region")
    screen = Image.new("RGB", (800, 800), "white")
    screen.paste(code, (100, 100))
    monkeypatch.setattr(cli, "capture_fullscreen", lambda on_slow: screen)
    monkeypatch.setattr(
        cli,
        "select_region",
        lambda image: image.crop((100, 100, 100 + code.width, 100 + code.height)),
    )
    target = tmp_path / "region.png"
    result = runner.invoke(cli.app, ["snip", "--json", "--save", str(target)])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["qr"]["text"] == "in the region"
    assert Image.open(target).size == code.size


def test_snip_cancel_exits_nonzero_and_saves_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "capture_fullscreen", lambda on_slow: Image.new("RGB", (8, 8)))
    monkeypatch.setattr(cli, "select_region", lambda image: None)
    target = tmp_path / "region.png"
    result = runner.invoke(cli.app, ["snip", "--save", str(target)])
    assert result.exit_code == 1
    assert not target.exists()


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
    result = runner.invoke(cli.app, ["capture", "--save", str(target)])
    assert result.exit_code == 0
    assert target.exists()


def test_capture_failure_exits_nonzero(monkeypatch):
    def fail(on_slow):
        raise CaptureError("portal gone")

    monkeypatch.setattr(cli, "capture_fullscreen", fail)
    result = runner.invoke(cli.app, ["capture"])
    assert result.exit_code == 1
