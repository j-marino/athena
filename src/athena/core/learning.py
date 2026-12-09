"""Potential learning resources: free pages that teach what a finding is about.

The links are in `athena/data/learning.json`. Each was checked to load and be on topic when it
was added. Athena never fetches them: they're only shown, and opened if you choose one.
"""

import functools
import json
import re
from dataclasses import dataclass
from pathlib import Path

from athena.core import parts
from athena.core.findings import Finding

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "learning.json"
MAX_RESOURCES = 3


@dataclass(frozen=True)
class Resource:
    title: str
    url: str
    site: str
    why: str


# Checked in order against a finding's title and detail. The first few topics that match are used.
_TOPICS = (
    (r"^It's really|magic bytes|first bytes|isn't what it seems", "magic-bytes"),
    (r"\bcanary\b", "no-canary"),
    (r"\bPIE\b|fixed addresses|position.independent", "no-pie"),
    (r"\bNX\b|shellcode|stack can run code", "nx-disabled"),
    (r"\blibc\b|ret2libc", "ret2libc"),
    (r"format string|printf", "format-string"),
    (r"\bROP\b|gadget|\bGOT\b|RELRO", "rop"),
    (r"buffer overflow|\bgets\b|overflow", "buffer-overflow"),
    (r"\bJWT\b|JSON Web Token", "jwt"),
    (r"\bSQL|login form", "sql-injection"),
    (r"robots\.txt", "robots-txt"),
    (r"git repository|\.git\b", "git-exposure"),
    (r"steghide|stegseek|passphrase", "steghide-stegseek"),
    (r"lowest bits?|\bLSB\b|alpha channel", "lsb-steganography"),
    (r"\bCRC\b|IHDR|PNG structure|\bchunk", "png-chunks-crc"),
    (r"spectrogram|\baudio\b|\bWAV\b|\bMP3\b", "audio-spectrogram"),
    (r"encrypted (entry|archive|zip)|zip password", "archives-zip-passwords"),
    (r"capture|\bpcap|tshark|wireshark|plain-text protocol", "pcap-analysis"),
    (r"metadata|\bEXIF\b|exiftool|\bGPS\b|comment", "metadata-exif"),
    (r"embedded|binwalk|hidden at offset|after the end|signature", "file-carving"),
    (r"\bRSA\b|modulus|public key", "rsa"),
    (r"\bXOR\b", "xor"),
    (r"caesar|vigen[eè]re|substitution|\bROT13\b|cipher", "classical-ciphers"),
    (r"\bhash(es)?\b|\bMD5\b|\bSHA-?\d", "hashes"),
    (r"base64|\bhex\b|encod|decod", "encodings"),
)
_CATEGORIES = {
    "pwn": "pwn-general",
    "rev": "rev-general",
    "crypto": "crypto-general",
    "web": "web-general",
    "forensics": "forensics-general",
    "stego": "stego-general",
    "steg": "stego-general",
    "osint": "osint-general",
}
_COMPILED = tuple((re.compile(pattern, re.IGNORECASE), topic) for pattern, topic in _TOPICS)


@functools.cache
def _library() -> dict[str, tuple[Resource, ...]]:
    try:
        data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    library = {}
    for topic, items in data.items():
        if topic.startswith("_") or not isinstance(items, list):
            continue
        library[topic] = tuple(
            Resource(item["title"], item["url"], item["site"], item["why"])
            for item in items
            if isinstance(item, dict)
            and str(item.get("url", "")).startswith("https://")
            and all(isinstance(item.get(key), str) for key in ("title", "site", "why"))
        )
    return library


def topics_for(finding: Finding) -> list[str]:
    """The topics a finding is about, most specific first, ending with its category's guides."""
    text = f"{finding.title}\n{finding.detail}"
    topics = [topic for pattern, topic in _COMPILED if pattern.search(text)]
    general = _CATEGORIES.get(finding.category)
    if general:
        topics.append(general)
    return list(dict.fromkeys(topics))


def resources_for(finding: Finding, limit: int = MAX_RESOURCES) -> list[Resource]:
    """Up to limit links for a finding, taking one from each topic in turn for variety.

    Flags and warnings get none, since there's nothing to learn from them.
    """
    if finding.kind in ("flag", "warning") or finding.title == "Next steps":
        return []
    library = _library()
    queues = [list(library.get(topic, ())) for topic in topics_for(finding)]
    chosen: list[Resource] = []
    while len(chosen) < limit and any(queues):
        for queue in queues:
            if queue and len(chosen) < limit:
                resource = queue.pop(0)
                if resource.url not in {item.url for item in chosen}:
                    chosen.append(resource)
    return chosen


LESSONS_FILE = DATA_FILE.parent / "lessons.json"


@functools.cache
def lessons() -> dict[str, tuple[str, str]]:
    """Short built-in lessons by topic: (title, text). They work offline."""
    found: dict[str, tuple[str, str]] = {}
    for file in (LESSONS_FILE, *parts.data_files("lessons.json")):
        try:
            data = json.loads(file.read_text(encoding="utf-8"))["lessons"]
        except (OSError, ValueError, KeyError):
            continue
        for topic, item in data.items():
            if isinstance(item, dict) and isinstance(item.get("title"), str):
                found.setdefault(topic, (item["title"], item["text"]))
    return found


def lesson_for(finding: Finding) -> tuple[str, str, str] | None:
    """(topic, title, text) of the lesson that fits a finding best, if there is one."""
    library = lessons()
    for topic in topics_for(finding):
        if topic in library:
            return (topic, *library[topic])
    return None


def links_for(topic: str) -> list[Resource]:
    return list(_library().get(topic, ()))


def getting_started() -> list[Resource]:
    return list(_library().get("general", ()))
