"""What an analysis produces, and how findings are ranked."""

from collections import Counter
from dataclasses import asdict, dataclass, field
from shutil import which
from typing import Literal

Kind = Literal["flag", "clue", "tip", "summary", "warning"]
KIND_ORDER = {"summary": 0, "flag": 1, "clue": 2, "warning": 3, "tip": 4}
KIND_LABELS = {
    "summary": "overview",
    "flag": "flag?",
    "clue": "clue",
    "warning": "limit",
    "tip": "try",
}
CATEGORY_NAMES = {
    "pwn": "binary exploitation (pwn)",
    "rev": "reverse engineering",
    "crypto": "cryptography",
    "web": "web",
    "forensics": "forensics",
    "stego": "steganography",
    "misc": "miscellaneous",
}
CHECKLISTS = {
    "pwn": (
        "Only run challenge binaries in a VM or container.",
        "Check the protections, as they decide the attack: no canary and no PIE points to ret2win.",
        "Find the input function and the buffer size, then the offset to the return address.",
        "Look for a win function, /bin/sh or useful gadgets.",
        "Read the source if there is any, and test locally before the remote service.",
    ),
    "rev": (
        "Run strings first, as simple checks sometimes contain the answer.",
        "Open it in Ghidra and start at main, working out what makes the check pass.",
        "Look for comparisons, encoded tables and XOR loops.",
        "Only run it in a VM or container. A debugger can reveal the decoded value at runtime.",
    ),
    "crypto": (
        "Identify the scheme and its parameters before anything else.",
        "Look for the weakness on purpose: small e, a reused nonce, ECB, a seeded random.",
        "Try quick checks first: factordb for n, CyberChef for layered encodings.",
    ),
    "web": (
        "Read the source closely for the route that handles the flag.",
        "Trace user input to anything dangerous: templates, SQL, file paths, deserialisation.",
        "Check robots.txt, cookies, hidden fields and any exposed .git folder.",
        "Only test the challenge's own server, as provided by the organisers.",
    ),
    "forensics": (
        "Confirm the real file type, since the extension can lie.",
        "Check metadata, then look for hidden or appended data.",
        "For captures, follow streams and export objects. For memory, identify the OS first.",
    ),
    "stego": (
        "Check metadata and comments, then trailing data after the end of the file.",
        "Try LSB tools, and look through each colour plane for images.",
        "For audio, view the spectrogram.",
        "Try a stego password from elsewhere in the challenge, including its name or description.",
    ),
    "misc": (
        "Read the challenge text again for hints about the format or tool.",
        "Try CyberChef's Magic operation on anything that looks encoded.",
    ),
}


@dataclass(frozen=True)
class Finding:
    path: str
    kind: Kind
    category: str
    title: str
    detail: str = ""
    commands: tuple[str, ...] = field(default_factory=tuple)

    @property
    def order(self) -> tuple[int, str]:
        return KIND_ORDER[self.kind], self.path

    def to_dict(self) -> dict:
        return asdict(self)


def command_is_available(command: str) -> bool:
    words = command.split()
    return bool(words) and which(words[0]) is not None


def summarise(findings: list[Finding]) -> list[Finding]:
    """Guess the challenge's category from the clues, and give a checklist for it."""
    weights = {"flag": 0, "clue": 3, "tip": 1, "warning": 0, "summary": 0}
    scores: Counter[str] = Counter()
    for finding in findings:
        scores[finding.category] += weights[finding.kind]
    ranked = [(name, score) for name, score in scores.most_common() if score and name in CHECKLISTS]
    if not ranked:
        return []
    results = []
    for name, _score in ranked[:2]:
        steps = "\n".join(f"{i}. {step}" for i, step in enumerate(CHECKLISTS[name], start=1))
        results.append(
            Finding(
                "",
                "summary",
                name,
                f"Could be {CATEGORY_NAMES[name]}",
                f"This is a guess from the files. Where to start:\n{steps}",
            )
        )
    return results
