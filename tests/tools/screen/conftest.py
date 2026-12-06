import pytest
import qrcode
from PIL import Image


def make_qr(data: str, box_size: int = 10) -> Image.Image:
    return qrcode.make(data, box_size=box_size, border=4).get_image().convert("RGB")


@pytest.fixture
def qr_image():
    return make_qr
