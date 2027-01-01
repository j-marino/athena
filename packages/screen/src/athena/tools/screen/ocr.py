"""Text extraction with Tesseract."""

import pytesseract
from PIL import Image

from athena.core import distro
from athena.core.sanitize import sanitize

# Screen text is small for Tesseract, so anything up to about 1080p gets enlarged first.
UPSCALE_BELOW = 2000
# Icons tend to come back as very short, uncertain words like "oO" or "QQ". Confidence alone can't
# separate them from text, since Tesseract can score real words far lower than this.
SHORT_WORD_LENGTH = 2
SHORT_WORD_MIN_CONFIDENCE = 80


def _tesseract_hint() -> str:
    system = distro.current()
    package = "tesseract-ocr" if system.family in ("debian", "suse") else "tesseract"
    return distro.install_hint(package, system)


class OCRError(Exception):
    """Text could not be extracted from the image."""


def extract_text(image: Image.Image, lang: str = "eng") -> str:
    try:
        data = pytesseract.image_to_data(
            _prepare(image), lang=lang, output_type=pytesseract.Output.DICT
        )
    except pytesseract.TesseractNotFoundError as exc:
        raise OCRError(f"Tesseract isn't installed. Try: {_tesseract_hint()}") from exc
    except (pytesseract.TesseractError, RuntimeError, OSError) as exc:
        raise OCRError(f"Tesseract failed: {exc}") from exc
    return sanitize(_rebuild_text(data))


def _prepare(image: Image.Image) -> Image.Image:
    gray = image.convert("L")
    if max(gray.size) < UPSCALE_BELOW:
        return gray.resize((gray.width * 2, gray.height * 2), Image.Resampling.LANCZOS)
    return gray


def _rebuild_text(data: dict) -> str:
    """Rebuild Tesseract's lines and blocks, leaving out what looks like misread UI graphics."""
    lines: dict[tuple[int, int, int], list[str]] = {}
    for block, paragraph, line, word, confidence in zip(
        data["block_num"],
        data["par_num"],
        data["line_num"],
        data["text"],
        data["conf"],
        strict=True,
    ):
        word = word.strip()
        if word and not _is_uncertain_short_word(word, float(confidence)):
            lines.setdefault((block, paragraph, line), []).append(word)

    output: list[str] = []
    previous_paragraph = None
    for (block, paragraph, _line), words in lines.items():
        words = _strip_edge_symbols(words)
        if not words:
            continue
        if previous_paragraph not in (None, (block, paragraph)):
            output.append("")
        previous_paragraph = (block, paragraph)
        output.append(" ".join(words))
    return "\n".join(output)


def _is_uncertain_short_word(word: str, confidence: float) -> bool:
    return len(word) <= SHORT_WORD_LENGTH and confidence < SHORT_WORD_MIN_CONFIDENCE


def _strip_edge_symbols(words: list[str]) -> list[str]:
    """Drop symbols at the ends of a line, as in "= Wikipedia", but keep them inside: "a = b"."""
    start, end = 0, len(words)
    while start < end and not _has_alphanumeric(words[start]):
        start += 1
    while end > start and not _has_alphanumeric(words[end - 1]):
        end -= 1
    return words[start:end]


def _has_alphanumeric(word: str) -> bool:
    return any(char.isalnum() for char in word)
