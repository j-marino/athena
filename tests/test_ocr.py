import shutil

import pytesseract
import pytest
from PIL import Image, ImageDraw, ImageFont

from athena.ocr import OCRError, extract_text

needs_tesseract = pytest.mark.skipif(not shutil.which("tesseract"), reason="needs tesseract")


def render(text: str) -> Image.Image:
    image = Image.new("RGB", (900, 120), "white")
    ImageDraw.Draw(image).text((20, 30), text, fill="black", font=ImageFont.load_default(size=40))
    return image


@needs_tesseract
def test_extracts_rendered_text():
    assert "Athena reads screens" in extract_text(render("Athena reads screens"))


@needs_tesseract
def test_blank_image_gives_empty_text():
    assert extract_text(Image.new("RGB", (300, 100), "white")) == ""


def test_missing_tesseract_raises_clear_error(monkeypatch):
    def missing(*_args, **_kwargs):
        raise pytesseract.TesseractNotFoundError()

    monkeypatch.setattr(pytesseract, "image_to_string", missing)
    with pytest.raises(OCRError, match="isn't installed"):
        extract_text(Image.new("RGB", (10, 10)))
