import pytest
from PIL import Image

from athena.tools.screen.qr import classify, decode_qr


def test_decodes_plain_code(qr_image):
    result = decode_qr(qr_image("hello athena"))
    assert result.text == "hello athena"
    assert result.kind == "text"
    assert len(result.corners) == 4


def test_decodes_small_code(qr_image):
    assert decode_qr(qr_image("small", box_size=3)).text == "small"


def test_decodes_code_embedded_in_larger_image(qr_image):
    code = qr_image("https://example.com/a")
    canvas = Image.new("RGB", (1920, 1080), "white")
    canvas.paste(code, (1200, 500))
    result = decode_qr(canvas)
    assert result.text == "https://example.com/a"
    assert result.kind == "url"
    xs = [x for x, _ in result.corners]
    assert 1200 <= min(xs) and max(xs) <= 1200 + code.width


def test_no_code_returns_none():
    assert decode_qr(Image.new("RGB", (400, 400), "white")) is None


def test_escape_sequences_are_removed(qr_image):
    result = decode_qr(qr_image("safe\x1b[2Jtext"))
    assert "\x1b" not in result.text
    assert "safe" in result.text


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("HTTPS://EXAMPLE.COM", "url"),
        ("WIFI:S:home;T:WPA;P:secret;;", "wifi"),
        ("otpauth://totp/a?secret=b", "otp"),
        ("ftp://example.com", "text"),
        ("just words", "text"),
    ],
)
def test_classify(text, kind):
    assert classify(text) == kind
