"""Opening links in the user's browser."""

import shutil
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

MAX_TABS = 20
# Without a pause, a browser that isn't running yet can miss links opened right after launch.
PAUSE_BETWEEN_LINKS = 0.4


class BrowserError(Exception):
    """The link could not be opened."""


def open_url(url: str) -> None:
    """Open an http or https link. Links can come from outside Athena, so others are refused."""
    _check(url)
    _launch(["xdg-open", url])


_IMAGE_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF8", b"BM")


def open_folder(folder: Path, inside: Path) -> None:
    """Open a folder of Athena's in the file manager. Only folders inside `inside` are allowed."""
    target = folder.resolve()
    if not target.is_dir() or not target.is_relative_to(inside.resolve()):
        raise BrowserError("Athena only opens its own folders.")
    _launch(["xdg-open", str(target)])


def open_image(file: Path, inside: Path) -> None:
    """Open an image Athena saved, in the image viewer.

    Saved files came from a challenge. Opening other kinds with the default app could run one,
    so only images are opened, checked by extension and by their first bytes.
    """
    target = file.resolve()
    if not target.is_file() or not target.is_relative_to(inside.resolve()):
        raise BrowserError("Athena only opens images it saved.")
    with open(target, "rb") as source:
        head = source.read(8)
    if target.suffix.casefold() not in (".png", ".jpg", ".jpeg", ".gif", ".bmp") or not any(
        head.startswith(magic) for magic in _IMAGE_MAGIC
    ):
        raise BrowserError("That isn't an image, so Athena won't open it. Look at it with xxd.")
    _launch(["xdg-open", str(target)])


def open_urls(urls: Sequence[str]) -> None:
    """Open each link in its own tab of the default browser."""
    if len(urls) > MAX_TABS:
        raise BrowserError(f"Refused to open more than {MAX_TABS} tabs at once.")
    # Checked first, so one bad link can't leave only some of them open.
    for url in urls:
        _check(url)
    firefox = _firefox_if_default()
    if firefox:
        # A single command is more reliable, especially when Firefox isn't running yet.
        command = [firefox]
        for url in urls:
            command += ["--new-tab", url]
        _launch(command)
        return
    for index, url in enumerate(urls):
        if index:
            time.sleep(PAUSE_BETWEEN_LINKS)
        _launch(["xdg-open", url])


def _check(url: str) -> None:
    try:
        scheme = urlsplit(url).scheme
    except ValueError:
        scheme = ""
    if scheme not in ("http", "https") or any(ord(char) < 32 for char in url):
        raise BrowserError(f"Refused to open this link: {url!r}")


def _firefox_if_default() -> str | None:
    try:
        result = subprocess.run(
            ["xdg-settings", "get", "default-web-browser"],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if "firefox" not in result.stdout.casefold():
        return None
    return shutil.which("firefox")


def _launch(command: list[str]) -> None:
    try:
        # The browser can keep running after this, so it isn't waited for.
        subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        raise BrowserError(f"Couldn't open the browser: {exc}") from exc
