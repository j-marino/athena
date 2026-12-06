"""Region selection. The Qt overlay runs in its own process; see overlay.py."""

import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image


class SnipError(Exception):
    """The region selection could not be completed."""


def select_region(image: Image.Image) -> Image.Image | None:
    """Let the user select part of the image. Returns the crop, or None if they cancelled."""
    if importlib.util.find_spec("PySide6") is None:
        raise SnipError("Region capture needs PySide6. Try: pip install 'athena[snip]'")
    # The frozen screen is sensitive, and this directory is private to the user.
    with tempfile.TemporaryDirectory(prefix="athena-") as directory:
        frozen = Path(directory) / "frozen.png"
        image.save(frozen, format="PNG", compress_level=1)
        process = subprocess.run(
            [sys.executable, "-m", "athena.tools.screen.snip.overlay", str(frozen)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
    if process.returncode != 0:
        detail = process.stderr.strip().splitlines()[-1:] or ["no details"]
        raise SnipError(f"The selection overlay failed: {detail[0]}")
    try:
        box = json.loads(process.stdout)
    except json.JSONDecodeError as exc:
        raise SnipError("The selection overlay returned an invalid result.") from exc
    return None if box is None else image.crop(tuple(box))
