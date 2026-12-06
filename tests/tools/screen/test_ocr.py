import shutil

import pytesseract
import pytest
from PIL import Image, ImageDraw, ImageFont

from athena.tools.screen.ocr import OCRError, _rebuild_text, extract_text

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

    monkeypatch.setattr(pytesseract, "image_to_data", missing)
    with pytest.raises(OCRError, match="isn't installed"):
        extract_text(Image.new("RGB", (10, 10)))


def tesseract_data(*lines):
    """Build Tesseract output from lines of (word, confidence) pairs."""
    data = {"block_num": [], "par_num": [], "line_num": [], "text": [], "conf": []}
    for number, line in enumerate(lines, start=1):
        for word, confidence in line:
            data["block_num"].append(1)
            data["par_num"].append(1)
            data["line_num"].append(number)
            data["text"].append(word)
            data["conf"].append(confidence)
    return data


def test_drops_uncertain_short_words_from_icons():
    data = tesseract_data([("oO", 35), ("oO", 35), ("en.wikipedia.org", 90)], [("OO", 69)])
    assert _rebuild_text(data) == "en.wikipedia.org"


def test_keeps_low_confidence_words_that_are_not_short():
    assert _rebuild_text(tesseract_data([("name.", 16)])) == "name."


def test_keeps_confident_short_words():
    assert _rebuild_text(tesseract_data([("OK", 95)])) == "OK"


def test_drops_symbols_at_line_edges_only():
    data = tesseract_data(
        [("=", 92), ("Wikipedia", 95), ("|", 90)], [("a", 95), ("=", 95), ("b", 95)]
    )
    assert _rebuild_text(data) == "Wikipedia\na = b"


def test_line_of_only_symbols_is_dropped():
    assert _rebuild_text(tesseract_data([("—", 90), ("=", 90)])) == ""


def test_blocks_are_separated_by_blank_line():
    data = {
        "block_num": [1, 2],
        "par_num": [1, 1],
        "line_num": [1, 1],
        "text": ["first", "second"],
        "conf": [95, 95],
    }
    assert _rebuild_text(data) == "first\n\nsecond"
