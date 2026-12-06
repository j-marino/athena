"""Text extraction with Tesseract."""

import pytesseract
from PIL import Image

from athena.sanitize import sanitize

# Screen text is small for Tesseract, so anything up to about 1080p gets enlarged first.
UPSCALE_BELOW = 2000


class OCRError(Exception):
    """Text could not be extracted from the image."""


def extract_text(image: Image.Image, lang: str = "eng") -> str:
    try:
        text = pytesseract.image_to_string(_prepare(image), lang=lang)
    except pytesseract.TesseractNotFoundError as exc:
        raise OCRError("Tesseract isn't installed. Try: sudo dnf install tesseract") from exc
    except (pytesseract.TesseractError, RuntimeError, OSError) as exc:
        raise OCRError(f"Tesseract failed: {exc}") from exc
    return sanitize(text).strip()


def _prepare(image: Image.Image) -> Image.Image:
    gray = image.convert("L")
    if max(gray.size) < UPSCALE_BELOW:
        return gray.resize((gray.width * 2, gray.height * 2), Image.Resampling.LANCZOS)
    return gray
