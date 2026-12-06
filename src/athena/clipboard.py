"""Copying to the Wayland clipboard."""

import subprocess


class ClipboardError(Exception):
    """The text could not be copied."""


def copy(text: str) -> None:
    """Copy text with wl-copy, passing it on stdin so it never appears in a process list."""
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
        raise ClipboardError("wl-copy isn't installed. Try: sudo dnf install wl-clipboard") from exc
    except (subprocess.SubprocessError, OSError) as exc:
        raise ClipboardError(f"Couldn't copy to the clipboard: {exc}") from exc
