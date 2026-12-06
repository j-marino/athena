from PIL import Image

from athena.tools.screen import pipeline
from athena.tools.screen.ocr import OCRError
from athena.tools.screen.qr import QRError


def fail_with(error):
    def fail(*_args, **_kwargs):
        raise error

    return fail


def test_ocr_failure_keeps_qr_result(monkeypatch, qr_image):
    monkeypatch.setattr(pipeline, "extract_text", fail_with(OCRError("no ocr")))
    result = pipeline.analyze(qr_image("kept"), ocr=True)
    assert result.qr.text == "kept"
    assert result.ocr_error == "no ocr"
    assert result.failed


def test_qr_failure_keeps_ocr_result(monkeypatch):
    monkeypatch.setattr(pipeline, "decode_qr", fail_with(QRError("no qr")))
    monkeypatch.setattr(pipeline, "extract_text", lambda _image: "kept")
    result = pipeline.analyze(Image.new("RGB", (10, 10)), ocr=True)
    assert result.text == "kept"
    assert result.qr_error == "no qr"


def test_ocr_is_off_by_default(monkeypatch):
    monkeypatch.setattr(pipeline, "extract_text", fail_with(AssertionError("shouldn't run")))
    result = pipeline.analyze(Image.new("RGB", (10, 10)))
    assert result.text is None
    assert not result.failed
