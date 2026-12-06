"""Make untrusted decoded text safe to display, paste or print."""

import unicodedata

_KEPT_CONTROLS = {"\n", "\t"}
# Bidirectional overrides can make displayed text read differently from its real content.
_BIDI_CONTROLS = set("‪‫‬‭‮⁦⁧⁨⁩")


def sanitize(text: str) -> str:
    """Remove control characters, so a crafted QR code can't send terminal escape sequences."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        char
        for char in normalized
        if char in _KEPT_CONTROLS
        or (unicodedata.category(char) != "Cc" and char not in _BIDI_CONTROLS)
    )
