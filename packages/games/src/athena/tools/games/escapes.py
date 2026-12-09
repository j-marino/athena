"""Filters what a level you added can send to your real terminal.

A terminal obeys special byte sequences in what programs print. Colours and cursor movement are
fine, and full-screen programs need them. Some others aren't: a sequence can write to your clipboard
(OSC 52), or make the terminal type a reply back, as if you had typed it. A `cat` in a level someone
else wrote could do either, so this removes them. Only levels you added go through it, as Athena's
own are written to be safe.

It reads a stream, so a sequence split across two reads is still recognised.
"""

import re

ESC = 0x1B
BEL = 0x07
# A long string with no end is either broken or an attempt to use up memory.
MAX_HELD = 64 * 1024
# Setting the window title is all that's kept of OSC: 0, 1 and 2.
_ALLOWED_OSC = re.compile(rb"[012];")
# DSR, DA and DECRQM ask the terminal to answer. Window operations (t) can also move the window.
_REPLYING_CSI_FINALS = {ord("n"), ord("c"), ord("t")}
_STRING_KINDS = {
    ord("]"): "osc",
    ord("P"): "drop",
    ord("_"): "drop",
    ord("^"): "drop",
    ord("X"): "drop",
}
# The same introducers as single characters, which some terminals also obey.
_C1_FORMS = {0x9B: "[", 0x9D: "]", 0x90: "P", 0x9F: "_", 0x9E: "^", 0x98: "X"}


class EscapeFilter:
    """Pass text, colours and movement. Drop clipboard writes, reports and control strings."""

    def __init__(self) -> None:
        self._state = "text"
        self._held = bytearray()
        self._kind = ""

    def feed(self, data: bytes) -> bytes:
        output = bytearray()
        for byte in data:
            self._step(byte, output)
        return bytes(output)

    def _step(self, byte: int, output: bytearray) -> None:
        match self._state:
            case "text":
                self._text(byte, output)
            case "c2":
                self._state = "text"
                if byte in _C1_FORMS:
                    self._introducer(ord(_C1_FORMS[byte]), output)
                else:
                    output += bytes((0xC2, byte))
            case "esc":
                self._introducer(byte, output)
            case "csi":
                self._csi(byte, output)
            case "csi-too-long":
                if 0x40 <= byte <= 0x7E:
                    self._state = "text"
            case "csi-too-long":
                if 0x40 <= byte <= 0x7E:
                    self._state = "text"
            case "string":
                self._string(byte, output)
            case "string-esc":
                self._string_after_esc(byte, output)

    def _text(self, byte: int, output: bytearray) -> None:
        if byte == ESC:
            self._state = "esc"
        elif byte == 0xC2:
            self._state = "c2"
        else:
            output.append(byte)

    def _introducer(self, byte: int, output: bytearray) -> None:
        self._held.clear()
        if byte == ord("["):
            self._state = "csi"
        elif byte in _STRING_KINDS:
            self._kind = _STRING_KINDS[byte]
            self._state = "string"
        elif byte == ord("Z"):  # Asks the terminal to identify itself.
            self._state = "text"
        else:
            self._state = "text"
            output += bytes((ESC, byte))

    def _csi(self, byte: int, output: bytearray) -> None:
        self._held.append(byte)
        if 0x40 <= byte <= 0x7E:
            self._state = "text"
            if not self._csi_asks_for_reply(byte):
                output += b"\x1b[" + self._held
            self._held.clear()
        elif byte in (ESC, 0x18, 0x1A):
            # A cancelled sequence: don't pass the pieces on.
            self._held.clear()
            self._state = "esc" if byte == ESC else "text"
        elif len(self._held) > 256:
            self._held.clear()
            self._state = "csi-too-long"

    def _csi_asks_for_reply(self, final: int) -> bool:
        if final in _REPLYING_CSI_FINALS:
            return True
        params = bytes(self._held[:-1])
        # Version and mode reports: CSI > q, CSI ? u, and CSI ? Pm $ p.
        return (
            (final == ord("q") and params.startswith(b">"))
            or (final == ord("u") and params.startswith(b"?"))
            or (final == ord("p") and params.endswith(b"$"))
        )

    def _string(self, byte: int, output: bytearray) -> None:
        if byte == BEL and self._kind in ("osc", "osc-too-long"):
            self._finish_string(output)
        elif byte == ESC:
            self._state = "string-esc"
        elif byte in (0x18, 0x1A):
            self._held.clear()
            self._state = "text"
        elif len(self._held) < MAX_HELD:
            self._held.append(byte)
        else:
            self._kind = "osc-too-long" if self._kind == "osc" else self._kind
            self._held.clear()

    def _string_after_esc(self, byte: int, output: bytearray) -> None:
        if byte == ord("\\"):
            self._finish_string(output)
            return
        # Any other escape ends the string too, and starts something new.
        self._held.clear()
        self._introducer(byte, output)

    def _finish_string(self, output: bytearray) -> None:
        if self._kind == "osc" and _ALLOWED_OSC.match(self._held) and b"?" not in self._held:
            output += b"\x1b]" + self._held + b"\x07"
        self._held.clear()
        self._state = "text"
