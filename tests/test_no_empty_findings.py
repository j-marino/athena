"""Every finding should say what it means. A bare title, like an image size, isn't useful."""

import io
import struct
import tarfile
import wave

import pytest
from PIL import Image

from athena.tools.ctf.scan import analyze_path as ctf_scan
from athena.tools.steg.scan import analyze_path as steg_scan


def make_samples(folder):
    Image.new("RGB", (902, 480), "skyblue").save(folder / "clouds.jpg")
    Image.new("RGBA", (40, 400), (1, 2, 3, 4)).save(folder / "tall.png")
    Image.new("P", (20, 20)).save(folder / "palette.gif")
    with wave.open(str(folder / "tone.wav"), "wb") as audio:
        audio.setnchannels(1)
        audio.setsampwidth(2)
        audio.setframerate(8000)
        audio.writeframes(struct.pack("<100h", *range(100)))
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo("notes.txt")
        info.size = 5
        archive.addfile(info, io.BytesIO(b"hello"))
    (folder / "bundle.tar").write_bytes(buffer.getvalue()[:700])  # Cut short on purpose.
    (folder / "notes.txt").write_text("nothing to see here")


@pytest.mark.parametrize("scan", [ctf_scan, steg_scan])
def test_every_finding_has_a_detail(tmp_path, scan):
    make_samples(tmp_path)
    empty = [finding.title for finding in scan(str(tmp_path)) if not finding.detail.strip()]
    assert empty == []
