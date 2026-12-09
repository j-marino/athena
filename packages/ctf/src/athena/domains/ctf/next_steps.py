"""Turns a scan's findings into a short, ordered guide: what Athena found, how it got there,
and what to do next. It's built only from the findings, so it never guesses beyond them.
"""

import re

from athena.core.findings import Finding
from athena.core.ranking import HINT_PREFIX, TITLE, Plan
from athena.domains.ctf.flags import is_placeholder_flag

MAX_STEPS = 5
# One cause can produce many similar clues, like every line a commit removed. Showing one of
# each kind leaves room for the other things worth trying.
MAX_STEPS_PER_FAMILY = 1
# The flag format a challenge states, as the CTF tool reports it.
_FORMAT_TITLE = re.compile(r"^Using the flag format (\S+?)\{\.\.\.\} from (.+)$")
# Clues worth doing first, with how much, by their permanent rule id. Rewording a title
# doesn't change these, and text a challenge put in a title can't raise its own rank.
RULE_WEIGHTS = {
    "ctf.file.disguised": 10,
    "ctf.file.bad_header": 10,
    "ctf.archive.zip_password": 9,
    # Random-looking data is often encrypted, so it ranks with the encryption clues.
    "ctf.file.high_entropy": 9,
    "ctf.git.history": 9,
    "ctf.git.removed_secret": 9,
    "ctf.web.git_exposed": 9,
    "ctf.rsa.decrypted": 9,
    "ctf.rsa.broken_key": 9,
    "ctf.rsa.small_e": 9,
    "ctf.brief.hint": 8,
    "ctf.decode.layers": 8,
    "ctf.decode.shifted_flag": 8,
    "ctf.web.robots": 7,
    "ctf.web.sitemap": 7,
    "ctf.web.hidden_field": 7,
    "ctf.web.html_comment": 7,
    "ctf.web.cookie": 7,
    "ctf.file.embedded": 7,
    "ctf.image.trailing_data": 7,
    "ctf.media.embedded": 7,
    "ctf.media.trailing_data": 7,
    "ctf.media.tag_picture": 7,
    "ctf.media.tag_file": 7,
    "athena.scan.inside": 6,
    "athena.scan.skipped_subfolders": 6,
}
DISGUISED_RULE = "ctf.file.disguised"
# The same, by title, for findings with no rule id yet: recipes' findings, the rest of the
# Python checks, and progress files saved before rule ids. Anything else counts by its kind.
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


def plan(findings: list[Finding]) -> Plan:
    useful = [f for f in findings if f.kind != "summary" and f.title != TITLE]
    found_flags = [f for f in useful if f.kind == "flag"]
    examples = [f for f in found_flags if is_placeholder_flag(f.title)]
    real = [f for f in found_flags if f not in examples]
    wanted, source = "", ""
    for finding in useful:
        match = _FORMAT_TITLE.match(finding.title)
        if match:
            wanted, source = match[1], match[2]
            # The format was worked out from an example flag, so that same flag is the example.
            if "example flag" in finding.detail:
                shown = [f for f in real if f.path == source and f.title.startswith(f"{wanted}{{")]
                examples += shown
                real = [f for f in real if f not in shown]
            break
    flags = sorted(real, key=lambda f: not f.title.startswith(f"{wanted}{{")) if wanted else real
    ranked = sorted(
        (f for f in useful if f.kind != "flag" and _weight(f) >= 4),
        key=_weight,
        reverse=True,
    )
    steps: list[Finding] = []
    seen: dict[str, int] = {}
    titles: set[str] = set()
    for finding in ranked:
        # The same clue on several files, like copies of one file, is one thing to try.
        if _covered(finding, flags) or finding.title in titles:
            continue
        titles.add(finding.title)
        family_name = family(finding.title)
        if seen.get(family_name, 0) < MAX_STEPS_PER_FAMILY and len(steps) < MAX_STEPS:
            seen[family_name] = seen.get(family_name, 0) + 1
            steps.append(finding)
    return Plan(flags, examples, steps, wanted, source)


def build(findings: list[Finding]) -> Finding | None:
    """One summary finding, or None when there's nothing specific to say."""
    useful = [f for f in findings if f.kind != "summary" and f.title != TITLE]
    found = plan(findings)
    flags = [*found.flags, *found.examples]
    if not flags and not found.steps:
        return None
    lines: list[str] = []
    if flags:
        lines.append("Possible flags, and how Athena reached them:")
        for flag in flags[:5]:
            lines.append(f"- {flag.title}")
            lines.append(f"  {route(flag, useful)}")
        lines.append("Check each one before submitting. The steps below show where to look.")
        lines.append("")
    if found.steps:
        lines.append("What to look at next:" if flags else "What to look at first:")
        for number, finding in enumerate(found.steps, 1):
            where = f" ({finding.path})" if finding.path else ""
            lines.append(f"{number}. {finding.title}{where}")
            command = finding.commands[0] if finding.commands else ""
            if command and "\n" not in command and len(command) <= 160:
                lines.append(f"   $ {command}")
    return Finding("", "summary", "misc", TITLE, "\n".join(lines).strip())


def family(title: str) -> str:
    """Which group of similar clues a title belongs to, like 'A commit removed this'."""
    if title.startswith(HINT_PREFIX):
        return HINT_PREFIX
    return title.split(":", 1)[0]


def _weight(finding: Finding) -> int:
    if finding.kind not in ("clue", "tip"):
        return _KIND_WEIGHT.get(finding.kind, 0)
    if finding.rule:
        return RULE_WEIGHTS.get(finding.rule, _KIND_WEIGHT.get(finding.kind, 0))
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


def route(flag: Finding, findings: list[Finding]) -> str:
    """How the flag was reached, as one line a learner can follow."""
    parts: list[str] = []
    outer, _, inner = flag.path.partition("!")
    for finding in findings:
        # The rule says what it is. The title is only read for the type to show, and is matched
        # alone only for a finding that has no rule.
        disguised = finding.rule in (DISGUISED_RULE, "")
        if finding.path == outer and disguised and finding.title.startswith("It's really"):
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
