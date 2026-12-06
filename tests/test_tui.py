from PIL import Image
from textual.widgets import Static

from athena.capture import CaptureError
from athena.clipboard import ClipboardError
from athena.pipeline import AnalysisResult
from athena.qr import QRResult
from athena.tui.app import AthenaApp

QR = QRResult(text="[bold]https://example.com[/bold]", kind="url", corners=())
IMAGE = Image.new("RGB", (8, 8))


def make_app(result=None, capture_error=None, copier=lambda _text: None):
    def capture(on_slow):
        if capture_error:
            raise capture_error
        return IMAGE

    return AthenaApp(
        delay=0,
        capture=capture,
        analyzer=lambda _image: result,
        copier=copier,
    )


def content(app, selector):
    return str(app.query_one(selector, Static).content)


async def run_capture(app, pilot):
    await pilot.press("c")
    await app.workers.wait_for_complete()
    await pilot.pause()


async def test_shows_results_without_interpreting_markup():
    app = make_app(AnalysisResult(qr=QR, text="[red]screen text[/red]"))
    async with app.run_test() as pilot:
        await run_capture(app, pilot)
        assert content(app, "#qr") == QR.text
        assert content(app, "#ocr") == "[red]screen text[/red]"
        assert app.query_one("#qr-panel").border_title == "QR code (url)"


async def test_no_qr_state():
    app = make_app(AnalysisResult(text="words"))
    async with app.run_test() as pilot:
        await run_capture(app, pilot)
        assert content(app, "#qr") == "No QR code found."


async def test_capture_error_is_shown_and_app_recovers():
    app = make_app(capture_error=CaptureError("portal gone"))
    async with app.run_test() as pilot:
        await run_capture(app, pilot)
        assert "portal gone" in content(app, "#status")
        assert not app._busy


async def test_analysis_error_is_shown():
    app = make_app(AnalysisResult(qr=QR, ocr_error="tesseract broke"))
    async with app.run_test() as pilot:
        await run_capture(app, pilot)
        assert content(app, "#qr") == QR.text
        assert content(app, "#ocr") == "tesseract broke"


async def test_copy_keys():
    copied = []
    app = make_app(AnalysisResult(qr=QR, text="words"), copier=copied.append)
    async with app.run_test() as pilot:
        await run_capture(app, pilot)
        await pilot.press("y", "t")
    assert copied == [QR.text, "words"]


async def test_copy_with_nothing_captured():
    copied = []
    app = make_app(copier=copied.append)
    async with app.run_test() as pilot:
        await pilot.press("y")
        assert "No QR code to copy" in content(app, "#status")
    assert copied == []


async def test_clipboard_failure_is_shown():
    def fail(_text):
        raise ClipboardError("wl-copy isn't installed")

    app = make_app(AnalysisResult(qr=QR), copier=fail)
    async with app.run_test() as pilot:
        await run_capture(app, pilot)
        await pilot.press("y")
        assert "wl-copy" in content(app, "#status")
