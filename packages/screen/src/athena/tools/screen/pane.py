"""The screen tool's page in the TUI."""

import time
from collections.abc import Callable

from PIL import Image
from textual import on, work
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Input, Label, Static

from athena.core import clipboard
from athena.tools.screen.capture import CaptureError, capture_fullscreen
from athena.tools.screen.pipeline import AnalysisResult, analyze
from athena.tools.screen.snip import SnipError, select_region
from athena.tui.pane import ToolPane
from athena.tui.widgets import Option, OptionsPanel, Toggle

OCR_OFF_MESSAGE = "Text extraction is off. Press o to turn it on."
NOTHING_CAPTURED = "Nothing captured yet."
IDLE_MESSAGE = "Press c to capture the screen or s to snip a region."


class ScreenPane(ToolPane):
    DEFAULT_CSS = """
    ScreenPane #delay-label { padding-right: 1; }
    ScreenPane #delay { width: 5; }
    ScreenPane #delay-unit { padding-left: 1; color: $text-muted; }
    ScreenPane #qr-panel { height: auto; max-height: 40%; }
    ScreenPane #ocr-panel { height: 1fr; }
    ScreenPane #status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        ("c", "capture", "Capture"),
        ("s", "snip", "Snip region"),
        ("o", "toggle_ocr", "OCR on/off"),
        ("d", "edit_delay", "Set delay"),
        ("y", "copy_qr", "Copy QR"),
        ("t", "copy_text", "Copy text"),
        ("escape", "leave_delay", ""),
    ]

    def __init__(
        self,
        capture: Callable[..., Image.Image] = capture_fullscreen,
        selector: Callable[[Image.Image], Image.Image | None] = select_region,
        analyzer: Callable[..., AnalysisResult] = analyze,
        copier: Callable[[str], None] = clipboard.copy,
    ) -> None:
        super().__init__()
        self._capture = capture
        self._selector = selector
        self._analyzer = analyzer
        self._copier = copier
        self._ocr = False
        self._delay = 0
        self._busy = False
        self.result: AnalysisResult | None = None

    def compose(self) -> ComposeResult:
        with OptionsPanel(id="options"):
            yield Toggle("OCR", id="ocr-toggle")
            with Option():
                yield Label("Delay", id="delay-label")
                yield Input(
                    value="0",
                    restrict=r"[0-9]{0,3}",
                    id="delay",
                    select_on_focus=True,
                    compact=True,
                )
                yield Label("s", id="delay-unit")
        # All content here can come from a QR code or the screen, so markup stays off throughout.
        with VerticalScroll(id="qr-panel", classes="panel") as qr_panel:
            qr_panel.border_title = "QR code"
            yield Static(NOTHING_CAPTURED, id="qr", markup=False)
        with VerticalScroll(id="ocr-panel", classes="panel") as ocr_panel:
            ocr_panel.border_title = "Text"
            yield Static(OCR_OFF_MESSAGE, id="ocr", markup=False)
        yield Static(IDLE_MESSAGE, id="status", markup=False)

    def action_toggle_ocr(self) -> None:
        self.query_one("#ocr-toggle", Toggle).toggle()

    @on(Toggle.Changed, "#ocr-toggle")
    def _ocr_changed(self, event: Toggle.Changed) -> None:
        self._ocr = event.value
        self._refresh_text_panel()
        state = "on" if self._ocr else "off"
        self._status(f"OCR {state}. This applies to the next capture.")

    def action_edit_delay(self) -> None:
        self.query_one("#delay", Input).focus()
        self._status("Type the delay in seconds, then press Enter.")

    def action_leave_delay(self) -> None:
        self.query_one("#delay", Input).value = str(self._delay)
        self.focus()

    @on(Input.Changed, "#delay")
    def _delay_changed(self, event: Input.Changed) -> None:
        self._delay = int(event.value or 0)

    @on(Input.Submitted, "#delay")
    def _delay_submitted(self, event: Input.Submitted) -> None:
        event.input.value = str(self._delay)
        self.focus()
        self._status(f"Delay set to {self._delay}s.")

    def action_capture(self) -> None:
        self._start(snip=False)

    def action_snip(self) -> None:
        self._start(snip=True)

    def _start(self, snip: bool) -> None:
        if self._busy:
            return
        self._busy = True
        self._run_capture(snip, self._delay, self._ocr)

    @work(thread=True, exit_on_error=True)
    def _run_capture(self, snip: bool, delay: int, ocr: bool) -> None:
        call = self.app.call_from_thread
        try:
            for remaining in range(delay, 0, -1):
                call(self._status, f"Capturing in {remaining}s. Switch to the window to capture.")
                time.sleep(1)
            call(self._status, "Capturing...")
            image = self._capture(on_slow=self._on_slow_capture)
            if snip:
                call(self._status, "Select a region: drag, then Enter. Esc cancels.")
                image = self._selector(image)
                if image is None:
                    call(self._finish, None, "Snip cancelled.")
                    return
            call(self._status, "Reading the image...")
            result = self._analyzer(image, ocr=ocr)
        except (CaptureError, SnipError) as exc:
            call(self._finish, None, f"Capture failed: {exc}")
        else:
            call(self._finish, result, None)

    def _on_slow_capture(self) -> None:
        self.app.call_from_thread(
            self._status, "Waiting for the screenshot portal. Check for a KDE permission prompt."
        )

    def _status(self, message: str) -> None:
        self.query_one("#status", Static).update(message)

    def _finish(self, result: AnalysisResult | None, message: str | None) -> None:
        self._busy = False
        if result is None:
            self._status(message)
            return
        self.result = result
        self._show_result(result)
        if result.qr:
            self.share(result.qr.text, "QR code")
        if result.failed:
            self._status("Finished with errors.")
        elif result.text:
            self._status("Done. Press y to copy the QR code or t to copy the text.")
        else:
            self._status("Done. Press y to copy the QR code.")

    def _show_result(self, result: AnalysisResult) -> None:
        qr_panel = self.query_one("#qr-panel")
        qr_panel.border_title = f"QR code ({result.qr.kind})" if result.qr else "QR code"
        if result.qr_error:
            qr_content = result.qr_error
        else:
            qr_content = result.qr.text if result.qr else "No QR code found."
        self.query_one("#qr", Static).update(qr_content)
        self._refresh_text_panel()

    def _refresh_text_panel(self) -> None:
        self.query_one("#ocr", Static).update(self._text_panel_content())

    def _text_panel_content(self) -> str:
        result = self.result
        if result and result.ocr_error:
            return result.ocr_error
        if result and result.text is not None:
            return result.text or "No text found."
        if not self._ocr:
            return OCR_OFF_MESSAGE
        return "Capture again to extract text." if result else NOTHING_CAPTURED

    def action_copy_qr(self) -> None:
        text = self.result.qr.text if self.result and self.result.qr else None
        self._copy(text, "QR code")

    def action_copy_text(self) -> None:
        self._copy(self.result.text if self.result else None, "text")

    def _copy(self, text: str | None, label: str) -> None:
        if not text:
            self._status(f"No {label} to copy.")
            return
        try:
            self._copier(text)
        except clipboard.ClipboardError as exc:
            self._status(str(exc))
        else:
            self._status(f"Copied {label} to the clipboard.")
