"""The Textual interface."""

import time
from collections.abc import Callable

from PIL import Image
from textual import work
from textual.app import App, ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Footer, Header, Static

from athena import clipboard
from athena.capture import CaptureError, capture_fullscreen
from athena.pipeline import AnalysisResult, analyze


class AthenaApp(App[None]):
    TITLE = "Athena"
    ENABLE_COMMAND_PALETTE = False
    CSS = """
    #qr-panel { height: auto; max-height: 40%; border: round $primary; padding: 0 1; }
    #ocr-panel { height: 1fr; border: round $primary; padding: 0 1; }
    #status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        ("c", "capture", "Capture"),
        ("y", "copy_qr", "Copy QR"),
        ("t", "copy_text", "Copy text"),
        ("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        delay: int = 3,
        capture: Callable[..., Image.Image] = capture_fullscreen,
        analyzer: Callable[[Image.Image], AnalysisResult] = analyze,
        copier: Callable[[str], None] = clipboard.copy,
    ) -> None:
        super().__init__()
        self._delay = delay
        self._capture = capture
        self._analyzer = analyzer
        self._copier = copier
        self._busy = False
        self.result: AnalysisResult | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        # All content here can come from a QR code or the screen, so markup stays off throughout.
        with VerticalScroll(id="qr-panel") as qr_panel:
            qr_panel.border_title = "QR code"
            yield Static("Nothing captured yet.", id="qr", markup=False)
        with VerticalScroll(id="ocr-panel") as ocr_panel:
            ocr_panel.border_title = "Text"
            yield Static("Nothing captured yet.", id="ocr", markup=False)
        yield Static("Press c to capture the screen.", id="status", markup=False)
        yield Footer()

    def action_capture(self) -> None:
        if self._busy:
            return
        self._busy = True
        self._run_capture()

    @work(thread=True, exit_on_error=True)
    def _run_capture(self) -> None:
        try:
            for remaining in range(self._delay, 0, -1):
                self._set_status(f"Capturing in {remaining}s. Switch to the window to capture.")
                time.sleep(1)
            self._set_status("Capturing...")
            image = self._capture(on_slow=self._on_slow_capture)
            self._set_status("Reading QR code and text...")
            result = self._analyzer(image)
        except CaptureError as exc:
            self.call_from_thread(self._finish, None, str(exc))
        else:
            self.call_from_thread(self._finish, result, None)

    def _on_slow_capture(self) -> None:
        self._set_status("Waiting for the screenshot portal. Check for a KDE permission prompt.")

    def _set_status(self, message: str) -> None:
        self.call_from_thread(self.query_one("#status", Static).update, message)

    def _finish(self, result: AnalysisResult | None, error: str | None) -> None:
        self._busy = False
        status = self.query_one("#status", Static)
        if result is None:
            status.update(f"Capture failed: {error}")
            return
        self.result = result
        self._show_result(result)
        if result.failed:
            status.update("Finished with errors.")
        else:
            status.update("Done. Press y to copy the QR code or t to copy the text.")

    def _show_result(self, result: AnalysisResult) -> None:
        qr_panel = self.query_one("#qr-panel")
        qr_panel.border_title = f"QR code ({result.qr.kind})" if result.qr else "QR code"
        if result.qr_error:
            qr_content = result.qr_error
        else:
            qr_content = result.qr.text if result.qr else "No QR code found."
        self.query_one("#qr", Static).update(qr_content)
        ocr_content = result.ocr_error or result.text or "No text found."
        self.query_one("#ocr", Static).update(ocr_content)

    def action_copy_qr(self) -> None:
        text = self.result.qr.text if self.result and self.result.qr else None
        self._copy(text, "QR code")

    def action_copy_text(self) -> None:
        self._copy(self.result.text if self.result else None, "text")

    def _copy(self, text: str | None, label: str) -> None:
        status = self.query_one("#status", Static)
        if not text:
            status.update(f"No {label} to copy.")
            return
        try:
            self._copier(text)
        except clipboard.ClipboardError as exc:
            status.update(str(exc))
        else:
            status.update(f"Copied {label} to the clipboard.")
