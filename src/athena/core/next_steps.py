"""Turns a scan's findings into a short, ordered guide: what Athena found, how it got there,
and what to do next. It's built only from the findings, so it never guesses beyond them.
"""

import re

from athena.core.findings import Finding

TITLE = "Next steps"
MAX_STEPS = 5
# Clues worth doing first, with how much. Anything else counts by its kind.
_PRIORITIES = (
    (r"^It's really|first bytes aren't", 10),
    (r"Password-protected|Encrypted entry|encrypted", 9),
    (r"passphrase", 9),
    (r"history has|A commit removed|exposes its \.git", 9),
    (r"share a prime|key is broken|Decrypted a message|Small e", 9),
    (r"^The description hints", 8),
    (r"Decodes through|shifted", 8),
    (r"length|compared byte by byte|XORs bytes", 8),
    (r"robots\.txt|sitemap|Hidden form field|HTML comment|Cookie|JWT", 7),
    (r"embedded|hidden at offset|after the end", 7),
    (r"^Scanned inside|subfolders? weren't scanned", 6),
)
_COMPILED = tuple((re.compile(pattern, re.IGNORECASE), weight) for pattern, weight in _PRIORITIES)
_KIND_WEIGHT = {"clue": 4, "output": 2, "tip": 1, "warning": 0}


def build(findings: list[Finding]) -> Finding | None:
    """One summary finding, or None when there's nothing specific to say."""
    useful = [f for f in findings if f.kind != "summary" and f.title != TITLE]
    flags = [f for f in useful if f.kind == "flag"]
    ranked = sorted(
        (f for f in useful if f.kind != "flag" and _weight(f) >= 4),
        key=_weight,
        reverse=True,
    )
    if not flags and not ranked:
        return None
    lines: list[str] = []
    if flags:
        lines.append("Possible flags, and how Athena reached them:")
        for flag in flags[:5]:
            lines.append(f"- {flag.title}")
            lines.append(f"  {_route(flag, useful)}")
        lines.append("Check each one before submitting. The steps below show where to look.")
        lines.append("")
    steps = [f for f in ranked if not _covered(f, flags)][:MAX_STEPS]
    if steps:
        lines.append("What to look at next:" if flags else "What to look at first:")
        for number, finding in enumerate(steps, 1):
            where = f" ({finding.path})" if finding.path else ""
            lines.append(f"{number}. {finding.title}{where}")
            command = finding.commands[0] if finding.commands else ""
            if command and "\n" not in command and len(command) <= 160:
                lines.append(f"   $ {command}")
    return Finding("", "summary", "misc", TITLE, "\n".join(lines).strip())


def _weight(finding: Finding) -> int:
    if finding.kind not in ("clue", "tip"):
        return _KIND_WEIGHT.get(finding.kind, 0)
    for pattern, weight in _COMPILED:
        if pattern.search(finding.title):
            return weight
    return _KIND_WEIGHT.get(finding.kind, 0)


def _covered(finding: Finding, flags: list[Finding]) -> bool:
    """A clue about a file whose flag is already found adds little as a next step."""
    base = finding.path.split("!", 1)[0]
    return (
        any(base and flag.path.split("!", 1)[0] == base for flag in flags) and _weight(finding) < 8
    )


def _route(flag: Finding, findings: list[Finding]) -> str:
    """How the flag was reached, as one line a learner can follow."""
    parts: list[str] = []
    outer, _, inner = flag.path.partition("!")
    for finding in findings:
        if finding.path == outer and finding.title.startswith("It's really"):
            really = finding.title.removeprefix("It's really ").split(", not", 1)[0]
            parts.append(f"{outer} is really {really}")
            break
    if inner:
        parts.append(f"{inner} inside {outer}" if not parts else f"{inner} inside")
    how = _how(flag.detail)
    if how:
        parts.append(how)
    elif not parts and flag.path:
        parts.append(f"in {flag.path}")
    return " -> ".join(parts) or "found in the files"


def _how(detail: str) -> str:
    first = detail.strip().splitlines()[0] if detail.strip() else ""
    for pattern, text in (
        (r"^Decoded in \d+ layers: (.+)", r"decoded \1"),
        (r"^Found by the '(.+?)' recipe", r"the '\1' recipe found it"),
        (r"^How: (.+?)\. ", r"\1"),
        (r"^Found in the git history", "found in the git history"),
        (r"^Found (?:in .+?, )?as (.+?)\.", r"found as \1"),
    ):
        match = re.match(pattern, first)
        if match:
            return match.expand(text)
    return ""
