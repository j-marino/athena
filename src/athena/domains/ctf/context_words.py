"""Likely passwords from the challenge itself: its file name, its metadata and its README.

Challenges often hide the password in plain sight, like a cat's name in a photo's description.
These words are only handed to recipes, read-only, in the sandbox.
"""

import re
from pathlib import Path

MAX_WORDS = 150
MAX_CANDIDATES = 600
MAX_TEXT_BYTES = 64 * 1024
HEAD_BYTES = 256 * 1024
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_'-]{2,24}")
_COMMON = set(
    "the and for with this that from your have just here what were they them their there then "
    "than into about when will would could should been also only some more most very like over "
    "file image photo picture data flag challenge title easy medium hard description readme txt "
    "jpg jpeg png gif bmp wav mp3 exif jfif adobe canon nikon sony model make software version "
    "copyright author artist comment comments null true false none".split()
)


def words_for(file: Path) -> list[str]:
    """Candidate passwords, the most likely first."""
    sources = [_split(file.stem), _strings(file), _nearby_text(file)]
    ordered: list[str] = []
    for words in sources:
        for word in words:
            if (
                word.casefold() not in _COMMON
                and word not in ordered
                and _wordlike(word)
                and not _alphabet_run(word)
            ):
                ordered.append(word)
    ordered = ordered[:MAX_WORDS]
    candidates: list[str] = []
    for word in ordered:
        for variant in (word, word.lower(), word.capitalize(), word.upper()):
            if variant not in candidates:
                candidates.append(variant)
    for word in ordered[:40]:
        for suffix in ("1", "123", "!", "2024", "2025", "2026"):
            candidates.append(word.lower() + suffix)
    return candidates[:MAX_CANDIDATES]


_WORD_SHAPE = re.compile(r"(?:[A-Z]?[a-z]+|[A-Z]+)[0-9]{0,4}")


def _wordlike(word: str) -> bool:
    """Shaped like something a person chose, not like random bytes from compressed data."""
    return bool(_WORD_SHAPE.fullmatch(word)) and bool(re.search(r"[aeiouyAEIOUY]", word))


def _alphabet_run(word: str) -> bool:
    """Runs like CDEFGHIJ, which come from binary tables rather than from people."""
    steps = sum(ord(b) - ord(a) == 1 for a, b in zip(word.lower(), word.lower()[1:], strict=False))
    return steps >= 4 and steps >= len(word) // 2


def as_file(file: Path) -> bytes:
    return ("\n".join(words_for(file)) + "\n").encode("utf-8", "replace")


def _split(text: str) -> list[str]:
    return [part for part in re.split(r"[_\-. ]+", text) if len(part) >= 3]


def _strings(file: Path) -> list[str]:
    """Words in readable runs near the start of the file, where metadata like EXIF lives."""
    try:
        with open(file, "rb") as source:
            head = source.read(HEAD_BYTES)
    except OSError:
        return []
    words = []
    for run in re.findall(rb"[\x20-\x7e]{8,}", head):
        text = run.decode("ascii")
        # Metadata is phrases, like "Pebble napping on the windowsill". Short runs of letters
        # also turn up by chance in compressed data, so only phrase-like runs count.
        letters = sum(char.isalpha() or char == " " for char in text)
        if " " in text.strip() and letters / len(text) > 0.75:
            words += _WORD.findall(text)
    return words


def _nearby_text(file: Path) -> list[str]:
    """The challenge's README and notes, beside the file or one folder up."""
    words = []
    for folder in (file.parent, file.parent.parent):
        try:
            entries = sorted(folder.iterdir())
        except OSError:
            continue
        for entry in entries:
            name = entry.name.casefold()
            if entry == file or not entry.is_file() or entry.is_symlink():
                continue
            if name.startswith("readme") or name.endswith((".txt", ".md")):
                try:
                    text = entry.read_bytes()[:MAX_TEXT_BYTES].decode("utf-8", "replace")
                except OSError:
                    continue
                words += _WORD.findall(text)
    return words
