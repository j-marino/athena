"""QR code decoding."""

from dataclasses import dataclass
from typing import Literal

import zxingcpp
from PIL import Image

from athena.core.sanitize import sanitize

QRKind = Literal["url", "wifi", "otp", "text"]


class QRError(Exception):
    """The image could not be scanned for a QR code."""


@dataclass(frozen=True)
class QRResult:
    text: str
    kind: QRKind
    # Corners in pixels, clockwise from the code's top-left.
    corners: tuple[tuple[int, int], ...]


def decode_qr(image: Image.Image) -> QRResult | None:
    """Return the first QR code found in the image, or None if there isn't one."""
    try:
        barcode = zxingcpp.read_barcode(image.convert("L"), formats=zxingcpp.BarcodeFormat.QRCode)
    except (ValueError, RuntimeError) as exc:
        raise QRError(f"Couldn't scan the image for a QR code: {exc}") from exc
    if barcode is None:
        return None
    text = sanitize(barcode.text)
    position = barcode.position
    corners = tuple(
        (point.x, point.y)
        for point in (
            position.top_left,
            position.top_right,
            position.bottom_right,
            position.bottom_left,
        )
    )
    return QRResult(text=text, kind=classify(text), corners=corners)


def classify(text: str) -> QRKind:
    lowered = text.strip().lower()
    if lowered.startswith(("http://", "https://")):
        return "url"
    if lowered.startswith("wifi:"):
        return "wifi"
    if lowered.startswith("otpauth://"):
        return "otp"
    return "text"
