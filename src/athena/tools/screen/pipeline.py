"""Runs QR decoding, and optionally OCR, on an image."""

from dataclasses import asdict, dataclass

from PIL import Image

from athena.tools.screen.ocr import OCRError, extract_text
from athena.tools.screen.qr import QRError, QRResult, decode_qr


@dataclass(frozen=True)
class AnalysisResult:
    qr: QRResult | None = None
    text: str | None = None
    qr_error: str | None = None
    ocr_error: str | None = None

    @property
    def failed(self) -> bool:
        return self.qr_error is not None or self.ocr_error is not None

    def to_dict(self) -> dict:
        return asdict(self)


def analyze(image: Image.Image, *, ocr: bool = False) -> AnalysisResult:
    """Run each step independently, so one failing still returns the other's result."""
    qr = text = qr_error = ocr_error = None
    try:
        qr = decode_qr(image)
    except QRError as exc:
        qr_error = str(exc)
    if ocr:
        try:
            text = extract_text(image)
        except OCRError as exc:
            ocr_error = str(exc)
    return AnalysisResult(qr=qr, text=text, qr_error=qr_error, ocr_error=ocr_error)
