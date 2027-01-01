"""Make untrusted decoded text safe to display, paste or print."""

import re
import unicodedata

from athena.contract.agent import agent_clean

__all__ = ["agent_clean", "sanitize", "strip_ansi"]

_KEPT_CONTROLS = {"\n", "\t"}
# Bidirectional overrides can make displayed text read differently from its real content.
_BIDI_CONTROLS = set("‪‫‬‭‮⁦⁧⁨⁩")


# Terminal escape sequences: colours and cursor moves (CSI), titles and links (OSC), and others.
_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI, like ESC[31m
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC, ended by BEL or ESC \\
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"  # DCS, SOS, PM and APC strings
    r"|\x1b[ -/]*[0-~]"  # Two-character sequences
    r"|\x9b[0-?]*[ -/]*[@-~]"  # 8-bit CSI
)


def strip_ansi(text: str) -> str:
    """Remove escape sequences whole. sanitize alone would leave their visible part, like [31m."""
    return _ANSI.sub("", text)


def sanitize(text: str) -> str:
    """Remove control characters, so a crafted QR code can't send terminal escape sequences."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        char
        for char in normalized
        if char in _KEPT_CONTROLS
        or (unicodedata.category(char) != "Cc" and char not in _BIDI_CONTROLS)
    )
