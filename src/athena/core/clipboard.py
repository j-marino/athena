"""Copying to and watching the Wayland clipboard."""

import asyncio
import subprocess
from collections.abc import AsyncIterator
from dataclasses import dataclass

from athena.core.distro import install_hint

MAX_WATCHED_BYTES = 64 * 1024
READ_TIMEOUT = 3.0
# Set by password managers such as KeePassXC on anything secret.
SECRET_TYPE = "x-kde-passwordManagerHint"
TEXT_TYPES = ("text/plain;charset=utf-8", "UTF8_STRING", "text/plain", "STRING", "TEXT")

_last_copied: str | None = None


class ClipboardError(Exception):
    """The clipboard could not be used."""


@dataclass(frozen=True)
class ClipboardChange:
    """A change to the clipboard. `text` is only set if it was safe and possible to read it."""

    text: str | None = None
    skipped: str | None = None


def copy(text: str) -> None:
    """Copy text with wl-copy, passing it on stdin so it never appears in a process list."""
    global _last_copied
    try:
        # wl-copy stays running in the background to serve the clipboard. Inheriting our pipes
        # would make this call wait for it, so its output goes to /dev/null.
        subprocess.run(
            ["wl-copy"],
            input=text.encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
    except FileNotFoundError as exc:
        raise ClipboardError(
            f"wl-copy isn't installed. Try: {install_hint('wl-clipboard')}"
        ) from exc
    except (subprocess.SubprocessError, OSError) as exc:
        raise ClipboardError(f"Couldn't copy to the clipboard: {exc}") from exc
    _last_copied = text


async def watch_clipboard() -> AsyncIterator[ClipboardChange]:
    """Yield each clipboard change until stopped. Nothing is stored or written to disk.

    The watched process is always stopped when this ends, however it ends.
    """
    try:
        process = await asyncio.create_subprocess_exec(
            "wl-paste",
            "--watch",
            "echo",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError as exc:
        raise ClipboardError(
            f"wl-paste isn't installed. Try: {install_hint('wl-clipboard')}"
        ) from exc
    try:
        while await process.stdout.readline():
            change = await read_change()
            if change.text is None or change.text != _last_copied:
                yield change
        raise ClipboardError("Clipboard watching stopped unexpectedly.")
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()


async def read_change() -> ClipboardChange:
    """Check the clipboard's types first, and read the text only if it's safe to."""
    types = await _offered_types()
    if not types:
        return ClipboardChange(skipped="The clipboard is empty.")
    if SECRET_TYPE in types:
        return ClipboardChange(skipped="Skipped: a password manager marked this as secret.")
    text_type = next((kind for kind in TEXT_TYPES if kind in types), None)
    if text_type is None:
        return ClipboardChange(skipped="Skipped: the clipboard doesn't contain text.")
    data = await _read(["--no-newline", "--type", text_type], MAX_WATCHED_BYTES + 1)
    if data is None:
        return ClipboardChange(skipped="Couldn't read the clipboard.")
    if len(data) > MAX_WATCHED_BYTES:
        return ClipboardChange(skipped="Skipped: the clipboard text is too long.")
    text = data.decode("utf-8", errors="replace")
    if not text.strip():
        return ClipboardChange(skipped="The clipboard is empty.")
    return ClipboardChange(text=text)


async def _offered_types() -> list[str]:
    data = await _read(["--list-types"], MAX_WATCHED_BYTES)
    return data.decode("utf-8", errors="replace").split("\n") if data else []


async def _read(arguments: list[str], limit: int) -> bytes | None:
    try:
        process = await asyncio.create_subprocess_exec(
            "wl-paste",
            *arguments,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        return None
    try:
        async with asyncio.timeout(READ_TIMEOUT):
            buffer = bytearray()
            # One read returns only what has arrived, so keep going to the end or the limit.
            while len(buffer) < limit:
                chunk = await process.stdout.read(limit - len(buffer))
                if not chunk:
                    break
                buffer += chunk
            data = bytes(buffer)
            # Very long content may not be read to the end, so this process is stopped below.
            if len(data) < limit:
                await process.wait()
                if process.returncode != 0:
                    return None
            return data
    except TimeoutError:
        return None
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()
