from PIL import Image
from textual.app import App
from textual.widgets import Input, Static

from athena.core.clipboard import ClipboardError
from athena.tools.screen.capture import CaptureError
from athena.tools.screen.pane import ScreenPane
from athena.tools.screen.pipeline import AnalysisResult
from athena.tools.screen.qr import QRResult
from athena.tools.screen.snip import SnipError
from athena.tui.widgets import Toggle

QR = QRResult(text="[bold]https://example.com[/bold]", kind="url", corners=())
IMAGE = Image.new("RGB", (8, 8))


class Harness(App[None]):
    """Hosts the pane alone, so its tests don't depend on the shell or other tools."""

    def __init__(self, pane):
        super().__init__()
        self.pane = pane

    def compose(self):
        yield self.pane

    def on_mount(self):
        self.pane.focus()


def make_app(
    result=None, capture_error=None, copier=lambda _text: None, selector=lambda image: image
):
    def capture(on_slow):
        if capture_error:
            raise capture_error
        return IMAGE

    def analyzer(_image, ocr):
        return result

    return Harness(ScreenPane(capture=capture, selector=selector, analyzer=analyzer, copier=copier))


def content(app, selector):
    return str(app.query_one(selector, Static).content)


async def press_and_wait(app, pilot, *keys):
    await pilot.press(*keys)
    await app.workers.wait_for_complete()
    await pilot.pause()


async def test_shows_results_without_interpreting_markup():
    app = make_app(AnalysisResult(qr=QR, text="[red]screen text[/red]"))
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "c")
        assert content(app, "#qr") == QR.text
        assert content(app, "#ocr") == "[red]screen text[/red]"
        assert app.query_one("#qr-panel").border_title == "QR code (url)"


async def test_no_qr_state():
    app = make_app(AnalysisResult(text="words"))
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "c")
        assert content(app, "#qr") == "No QR code found."


async def test_capture_error_is_shown_and_pane_recovers():
    app = make_app(capture_error=CaptureError("portal gone"))
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "c")
        assert "portal gone" in content(app, "#status")
        assert not app.pane._busy


async def test_analysis_error_is_shown():
    app = make_app(AnalysisResult(qr=QR, ocr_error="tesseract broke"))
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "c")
        assert content(app, "#qr") == QR.text
        assert content(app, "#ocr") == "tesseract broke"


async def test_copy_keys():
    copied = []
    app = make_app(AnalysisResult(qr=QR, text="words"), copier=copied.append)
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "c")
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
        await press_and_wait(app, pilot, "c", "y")
        assert "wl-copy" in content(app, "#status")


async def test_snip_analyzes_the_selected_region():
    region = Image.new("RGB", (2, 2))
    seen = []

    def analyzer(image, ocr):
        seen.append(image)
        return AnalysisResult(qr=QR)

    app = Harness(
        ScreenPane(capture=lambda on_slow: IMAGE, selector=lambda _image: region, analyzer=analyzer)
    )
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "s")
        assert content(app, "#qr") == QR.text
    assert seen == [region]


async def test_snip_cancel_keeps_previous_result():
    selections = iter([IMAGE, None])
    app = make_app(AnalysisResult(qr=QR), selector=lambda _image: next(selections))
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "s")
        await press_and_wait(app, pilot, "s")
        assert "cancelled" in content(app, "#status")
        assert content(app, "#qr") == QR.text
        assert not app.pane._busy


async def test_snip_failure_is_shown():
    def fail(_image):
        raise SnipError("needs PySide6")

    app = make_app(selector=fail)
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "s")
        assert "needs PySide6" in content(app, "#status")


def recording_app(seen):
    def analyzer(_image, ocr):
        seen.append(ocr)
        return AnalysisResult()

    return Harness(ScreenPane(capture=lambda on_slow: IMAGE, analyzer=analyzer))


async def test_ocr_defaults_off_and_key_turns_it_on_for_next_capture():
    seen = []
    app = recording_app(seen)
    async with app.run_test() as pilot:
        assert "Press o" in content(app, "#ocr")
        await press_and_wait(app, pilot, "c")
        await press_and_wait(app, pilot, "o")
        assert app.query_one("#ocr-toggle", Toggle).value is True
        await press_and_wait(app, pilot, "c")
    assert seen == [False, True]


async def test_clicking_the_checkbox_changes_ocr():
    seen = []
    app = recording_app(seen)
    async with app.run_test() as pilot:
        await pilot.click("#ocr-toggle")
        await press_and_wait(app, pilot, "c")
    assert seen == [True]


async def test_turning_ocr_off_keeps_existing_text_visible():
    app = make_app(AnalysisResult(text="kept"))
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "c", "o")
        assert content(app, "#ocr") == "kept"


async def test_capture_is_instant_by_default(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _s: (_ for _ in ()).throw(AssertionError("slept")))
    app = make_app(AnalysisResult())
    async with app.run_test() as pilot:
        await press_and_wait(app, pilot, "c")
        assert content(app, "#qr") == "No QR code found."


async def test_delay_can_be_typed_and_is_used(monkeypatch):
    slept = []
    monkeypatch.setattr("athena.tools.screen.pane.time.sleep", slept.append)
    app = make_app(AnalysisResult())
    async with app.run_test() as pilot:
        await pilot.press("d", "2", "enter")
        assert "Delay set to 2s" in content(app, "#status")
        assert app.focused is app.pane
        await press_and_wait(app, pilot, "c")
    assert slept == [1, 1]


async def test_delay_field_rejects_non_digits_and_empty_means_zero():
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press("d", "c", "x", "enter")
        assert app.query_one("#delay", Input).value == "0"
        assert app.pane._delay == 0
        await pilot.press("d", "backspace", "enter")
        assert app.query_one("#delay", Input).value == "0"


async def test_escape_leaves_the_delay_field():
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press("d")
        assert app.focused is app.query_one("#delay")
        assert "press Enter" in content(app, "#status")
        await pilot.press("backspace", "escape")
        assert app.focused is app.pane
        assert app.query_one("#delay", Input).value == "0"


async def test_options_sit_in_a_panel_matching_the_others():
    app = make_app()
    async with app.run_test():
        options = app.query_one("#options")
        assert options.has_class("panel")
        assert options.border_title == "Options"
        assert options.styles.border == app.query_one("#qr-panel").styles.border


async def test_ocr_state_is_visible_without_relying_on_colour():
    app = make_app()
    async with app.run_test() as pilot:
        toggle = app.query_one("#ocr-toggle", Toggle)
        assert "X" not in toggle.render().plain
        await pilot.press("o")
        assert "X" in toggle.render().plain
