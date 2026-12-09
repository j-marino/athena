"""Explaining a command, and warning about risky ones, without ever running it.

Meanings come from Athena's own notes, then the program's manual page. A wrong meaning is worse than
none, so anything unclear in a manual gives no answer, and the unknown program is never run to find
out. Warnings come from fixed patterns on the text. They can miss things, so no warning doesn't mean
a command is safe.
"""

import json
import os
import re
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path

from athena.contract import Action, Finding, Report
from athena.core import flag_notes
from athena.safety import probe

DOMAIN = "shell"
MAX_MEANING = 90
# Raise this when parse_manual changes, so cached results from the old parser aren't used.
PARSER_VERSION = 2
_FLAG_LINE = re.compile(r"^\s+(-[^\s].*)$")
_OPTION = re.compile(
    r"(--?[A-Za-z0-9][A-Za-z0-9-]*)"  # The flag, then at most one value, like =DIR, <n> or [=WHEN].
    r"(?:\[?[= ]?(?:<[^>]*>|[A-Z_][A-Z0-9_:.-]*|[a-z_]+)(?:\[[^\]]*\])?\]?|\[=[^\]]*\])?"
)
_PROTOCOLS = re.compile(r"^\((?:[A-Z0-9]+ ?)+\)\s+")
_UNFINISHED = {"a", "an", "the", "of", "to", "with", "for", "by", "and", "or", "in", "on", "from"}
_SEPARATOR = re.compile(r"\s*(?:\||&&|;|\|\|)\s*")


@dataclass(frozen=True)
class Explained:
    flag: str
    meaning: str
    source: str  # notes or manual.


@dataclass(frozen=True)
class Stage:
    program: str
    summary: str
    flags: tuple[Explained, ...]
    unknown: tuple[str, ...]


def _option_line(text: str) -> tuple[list[str], str]:
    """The flags an option line documents, and a description if it's on the same line.

    Some manuals put a description straight after a flag, past a wide gap. Anything else after a
    flag must look like a value, or it isn't an option line, and it gives no answer. Otherwise the
    wrapped end of a sentence could be read as what the flag means.
    """
    head, gap, rest = text.partition("  ")
    names = []
    for part in head.split(","):
        match = _OPTION.fullmatch(part.strip())
        if not match:
            return [], ""
        names.append(match[1])
    return names, rest.strip() if gap else ""


def _first_clause(lines: list[str]) -> str:
    """The start of a description. If it's not a real sentence, it isn't used."""
    text = " ".join(" ".join(line.split()) for line in lines)
    # curl starts each one with the protocols it applies to, like (HTTP FTP).
    text = _PROTOCOLS.sub("", text)
    # A full stop straight after a space is a value, as in ls's "starting with .", not an end.
    text = re.split(r"(?<=\S[.;:])\s", text, maxsplit=1)[0].rstrip(".;:").rstrip()
    if len(text) < 5 or " " not in text or text.startswith("-") or len(text) > MAX_MEANING:
        return ""
    if text.rsplit(" ", 1)[-1].casefold() in _UNFINISHED:
        return ""  # It stops mid-sentence, so it would say less than it seems to.
    return text[0].lower() + text[1:] if text[1:2].islower() else text


def parse_manual(text: str) -> dict[str, str]:
    """Flags and their meanings, only from a manual's options layout. Conflicts are thrown out."""
    lines = text.splitlines()
    found: dict[str, str] = {}
    conflicted: set[str] = set()
    # A meaning given to flags on two different lines doesn't tell them apart, as when grep
    # starts both -c and -l with "Suppress normal output". Neither gets it.
    lines_for: dict[str, set[int]] = {}
    names_for: dict[str, set[str]] = {}
    for index, line in enumerate(lines):
        match = _FLAG_LINE.match(line)
        if not match:
            continue
        names, same_line = _option_line(match[1])
        if not names:
            continue
        indent = len(line) - len(line.lstrip())
        body = [same_line] if same_line else []
        for following in lines[index + 1 : index + 4]:
            if not following.strip() or len(following) - len(following.lstrip()) <= indent:
                break
            body.append(following)
        meaning = _first_clause(body)
        if not meaning:
            continue
        lines_for.setdefault(meaning, set()).add(index)
        names_for.setdefault(meaning, set()).update(names)
        for name in names:
            if name in found and found[name] != meaning:
                conflicted.add(name)
            found.setdefault(name, meaning)
    for meaning, where in lines_for.items():
        if len(where) > 1:
            conflicted |= names_for[meaning]
    return {name: meaning for name, meaning in found.items() if name not in conflicted}


def _summary(text: str) -> str:
    """The one-line description from a manual's NAME section."""
    match = re.search(r"^NAME\s*\n\s*\S.*?\s[-‐–—]+\s+(.+)$", text, re.M)
    return match[1].strip() if match else ""


def _manual(program: str, subcommand: str, read=probe.read_manual) -> str:
    if subcommand:
        text = read(f"{program}-{subcommand}")
        if text:
            return text
    return read(program)


def _cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "athena" / "flag-notes"


def _stamp(program: str) -> str:
    """Changes when the program is updated, and so, usually, its manual. Nothing is run."""
    found = shutil.which(program)
    if not found:
        return ""
    try:
        info = os.stat(found)
    except OSError:
        return ""
    return f"{PARSER_VERSION}:{info.st_mtime_ns}:{info.st_size}"


def _looked_up(program: str, subcommand: str, read) -> tuple[dict[str, str], str]:
    """A manual's flags and summary, kept in ~/.cache/athena/flag-notes until the program changes.

    Reading a manual takes 10 to 200 ms, so each is only parsed once. A cache file that's damaged
    or doesn't match is simply read again from the manual.
    """
    if read is not None:
        text = _manual(program, subcommand, read)
        return (parse_manual(text) if text else {}), _summary(text)
    stamp = _stamp(program)
    file = _cache_dir() / f"{program}-{subcommand or '_'}.json"
    if stamp:
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
            flags, summary = data["flags"], data["summary"]
            valid = isinstance(flags, dict) and isinstance(summary, str)
            if valid and data.get("stamp") == stamp:
                if all(isinstance(k, str) and isinstance(v, str) for k, v in flags.items()):
                    return flags, summary
        except (OSError, ValueError, KeyError, TypeError):
            pass
    text = _manual(program, subcommand, probe.read_manual)
    flags, summary = (parse_manual(text) if text else {}), _summary(text)
    if stamp and text:
        try:
            file.parent.mkdir(parents=True, exist_ok=True)
            temp = file.with_name(f".{file.name}.tmp")
            temp.write_text(json.dumps({"stamp": stamp, "flags": flags, "summary": summary}))
            os.replace(temp, file)
        except OSError:
            pass  # Without a cache it's only slower.
    return flags, summary


def explain(command: str, read=None) -> list[Stage]:
    """Each part of a command, and what its flags mean, as far as Athena can honestly say."""
    stages = []
    for part in flag_notes._stages(command):
        words = list(part)
        while words and words[0] in ("sudo", "doas", "command", "time", "nice"):
            words = words[1:]
        if not words or not probe.valid_program(words[0]):
            continue
        program = words[0]
        subcommand = words[1] if len(words) > 1 and not words[1].startswith("-") else ""
        known = {
            note.flag: note.meaning
            for note in flag_notes.notes_for(" ".join(shlex.quote(w) for w in words))
        }
        subcommand = subcommand if probe.valid_program(subcommand) else ""
        manual, summary = _looked_up(program, subcommand, read)
        flags, unknown = [], []
        seen: set[str] = set()
        for word in words[1:]:
            if not word.startswith("-") or word == "-" or word == "--":
                continue
            name = word.split("=", 1)[0] if word.startswith("--") else word
            noted = [(flag, meaning) for flag, meaning in known.items() if flag == name]
            if not noted and not word.startswith("--") and len(word) > 2:
                noted = [(f"-{c}", known[f"-{c}"]) for c in word[1:] if f"-{c}" in known]
                noted = noted if len(noted) == len(word) - 1 else []
            if noted:
                for flag, meaning in noted:
                    if flag not in seen:
                        seen.add(flag)
                        flags.append(Explained(flag, meaning, "notes"))
            elif name in manual:
                if name not in seen:
                    seen.add(name)
                    flags.append(Explained(name, manual[name], "manual"))
            else:
                unknown.append(name)
        stages.append(Stage(program, summary, tuple(flags), tuple(unknown)))
    return stages


RISKS = (
    (
        "cmd.pipe_to_shell",
        r"\b(?:curl|wget|fetch)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|fi)?sh\b",
        "high",
        "This runs whatever a website sends, straight away",
        "You can't see it first, and the site could change it or send you something different. "
        "Download it to a file, read it, then run it.",
    ),
    (
        "cmd.rm_root",
        r"\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*(?:--no-preserve-root\s+)?(?:/|/\*|~|~/|\$HOME/?|\"\$HOME\"/?)(?:\s|$)",
        "high",
        "This deletes a whole home or system folder",
        "Check the path, then check it again. There's no undo.",
    ),
    (
        "cmd.rm_variable",
        r"\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*\"?\$\{?[A-Za-z_]+\}?\"?(?:/|\s|$)",
        "high",
        "This deletes a folder named by a variable",
        "If the variable is empty, it can point somewhere you didn't mean. Using ${NAME:?} makes "
        "the shell stop if it's empty.",
    ),
    (
        "cmd.rm_force_star",
        r"\brm\s+(?:-\S+\s+)*-\S*[fF]\S*\s+(?:-\S+\s+)*\*",
        "medium",
        "This deletes everything here without asking",
        "Run ls with the same pattern first, to see what it matches.",
    ),
    (
        "cmd.chmod_777",
        r"\bchmod\s+(?:-\S+\s+)*0?777\b",
        "medium",
        "This lets anyone read, change and run these files",
        "It usually hides a problem rather than fixing it. Give access to the owner or group that "
        "needs it.",
    ),
    (
        "cmd.dd_device",
        r"\bdd\b.*\bof=/dev/(?!null\b|zero\b|stdout\b)\S+",
        "high",
        "This writes straight to a disk",
        "It overwrites what's there, with no undo. Check the device name with lsblk first.",
    ),
    (
        "cmd.mkfs",
        r"\bmkfs(?:\.\w+)?\b",
        "high",
        "This erases a disk or partition",
        "Check the device name with lsblk first. There's no undo.",
    ),
    (
        "cmd.write_device",
        r">\s*/dev/(?:sd[a-z]|nvme\d|vd[a-z]|mmcblk\d)",
        "high",
        "This writes straight over a disk",
        "It overwrites what's there, with no undo.",
    ),
    (
        "cmd.fork_bomb",
        r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
        "high",
        "This is a fork bomb",
        "It starts processes until the machine stops responding. Don't run it.",
    ),
    (
        "cmd.insecure_tls",
        r"\b(?:curl\b.*\s(?:-k|--insecure)\b|wget\b.*--no-check-certificate)",
        "medium",
        "This turns off checking who the website really is",
        "Someone on your network could pretend to be that site. Fix the certificate problem "
        "instead, if you can.",
    ),
    (
        "cmd.force_push",
        r"\bgit\s+push\b.*(?:\s-f\b|\s--force(?!-with-lease)\b)",
        "medium",
        "This can overwrite other people's work on the server",
        "--force-with-lease is safer: it refuses if someone else pushed since you last looked.",
    ),
    (
        "cmd.reset_hard",
        r"\bgit\s+(?:reset\s+--hard|clean\s+-\S*f)",
        "low",
        "This throws away uncommitted work",
        "git status shows what you'd lose, and git stash keeps it safe.",
    ),
    (
        "cmd.password_on_line",
        r"(?:\s-p\S+|--password[= ]\S+|\bsshpass\s+-p)",
        "low",
        "This looks like a password on the command line",
        "Other programs on this machine can see it, and it stays in your shell history.",
    ),
)
_COMPILED = tuple((rule, re.compile(pattern), *rest) for rule, pattern, *rest in RISKS)


def check(command: str) -> Report:
    """Fixed patterns only. It never runs the command, and no warning doesn't mean it's safe."""
    findings = [
        Finding(
            rule,
            rule,
            DOMAIN,
            severity,
            "likely",
            "A fixed pattern in the command's text. It doesn't understand the command.",
            title,
            why,
            lessons=(),
            contains_external_text=False,
        )
        for rule, pattern, severity, title, why in _COMPILED
        if pattern.search(command)
    ]
    return Report("cmd", "check", "ok", {}, (), (), tuple(findings))


def explain_action(program: str) -> Action:
    return Action("manual", "Read its manual", ("man", program))
