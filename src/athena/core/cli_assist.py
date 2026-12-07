"""Suggests commands and short scripts from what you run in your terminal. Nothing is run.

It looks at the command, whether it failed, and any files it mentions, which it identifies by
reading their first bytes. Suggestions are commands to copy, each with why it might help.
"""

import re
import shlex
import shutil
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from athena.core import filetypes, recipes, wordlists
from athena.core.suggestion import COPY, Suggestion
from athena.core.terminal import Command

TOOL = "assist"
SAVE_RECIPE = "save_recipe"
MAX_FILES = 3
MAX_SUGGESTIONS = 8
MAX_LISTED = 200
RECIPE_SECTIONS = ("ctf", "steg")
_WRAPPERS = {"sudo", "doas", "time", "nice", "nohup", "command", "builtin", "exec", "env"}
# Where to get common CTF tools on Fedora, for when a command isn't found.
PACKAGES = {
    "binwalk": "sudo dnf install binwalk",
    "steghide": "sudo dnf install steghide",
    "exiftool": "sudo dnf install perl-Image-ExifTool",
    "john": "sudo dnf install john",
    "zip2john": "sudo dnf install john",
    "hashcat": "sudo dnf install hashcat",
    "nmap": "sudo dnf install nmap",
    "tshark": "sudo dnf install wireshark-cli",
    "wireshark": "sudo dnf install wireshark",
    "gdb": "sudo dnf install gdb",
    "checksec": "sudo dnf install checksec",
    "radare2": "sudo dnf install radare2",
    "r2": "sudo dnf install radare2",
    "pngcheck": "sudo dnf install pngcheck",
    "foremost": "sudo dnf install foremost",
    "sqlmap": "sudo dnf install sqlmap",
    "gobuster": "sudo dnf install gobuster",
    "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
    "stegseek": "Download it from https://github.com/RickdeJager/stegseek/releases",
    "zsteg": "gem install --user-install zsteg",
    "xxd": "sudo dnf install vim-common",
    "pwn": "pipx install pwntools",
    "ghidra": "flatpak install flathub org.ghidra_sre.Ghidra",
    "sox": "sudo dnf install sox",
    "ffmpeg": "sudo dnf install ffmpeg-free",
}


@dataclass
class Session:
    """What the assistant remembers between commands: your recent commands, per terminal."""

    recent: dict[str, deque[Command]] = field(default_factory=dict)

    def add(self, command: Command) -> list[Command]:
        history = self.recent.setdefault(command.shell, deque(maxlen=20))
        history.append(command)
        return list(history)


def suggest(command: Command, session: Session | None = None) -> list[Suggestion]:
    words = _words(command.text)
    if not words:
        return []
    history = session.add(command) if session else [command]
    program = Path(words[0]).name
    found: list[Suggestion] = []
    if command.exit_code == 127 or (command.failed and shutil.which(program) is None):
        found += _not_found(program)
    handler = _run_binary if words[0].startswith("./") else _HANDLERS.get(program)
    if handler:
        found += handler(command, words)
    for file in _files(command, words)[:MAX_FILES]:
        found += _about_file(file, program)
    found += _from_history(history, command)
    unique: dict[str, Suggestion] = {}
    for item in found:
        unique.setdefault(item.payload or item.title, item)
    return list(unique.values())[:MAX_SUGGESTIONS]


def _offer(title: str, command: str, why: str, confidence: str = "high") -> Suggestion:
    return Suggestion(TOOL, title, COPY, command, why, confidence)


def _q(text: str) -> str:
    return shlex.quote(text)


def _words(text: str) -> list[str]:
    try:
        words = shlex.split(text)
    except ValueError:
        words = text.split()
    # Skip wrappers like sudo and leading VAR=value, to find the real program.
    while words and (words[0] in _WRAPPERS or re.fullmatch(r"[A-Za-z_]\w*=.*", words[0])):
        words = words[1:]
    # Only the first command of a pipeline or list is used.
    for index, word in enumerate(words):
        if word in ("|", "||", "&&", ";"):
            return words[:index]
    return words


def _files(command: Command, words: list[str]) -> list[Path]:
    files = []
    for word in words[1:]:
        if word.startswith("-") or len(word) > 400:
            continue
        path = Path(word).expanduser()
        if not path.is_absolute():
            path = Path(command.folder) / path
        try:
            if path.is_file() and not path.is_symlink():
                files.append(path)
        except OSError:
            continue
    return files


def _kinds(path: Path) -> set[str]:
    try:
        with open(path, "rb") as source:
            head = source.read(filetypes.HEAD_BYTES)
    except OSError:
        return set()
    return filetypes.kinds_of(path.name, head)


def _wordlist(kind: str) -> str:
    chosen = wordlists.chosen(kind)
    return _q(str(chosen)) if chosen else f"$(athena wordlists path {kind})"


# ---- by program


def _not_found(program: str) -> list[Suggestion]:
    install = PACKAGES.get(program)
    if install:
        return [_offer(f"Install {program}", install, f"{program} isn't installed.")]
    return [
        _offer(
            f"Find which package has {program}",
            f"dnf provides '*/bin/{program}'",
            "The command wasn't found. This finds the package that provides it.",
            "low",
        )
    ]


def _cd(command: Command, words: list[str]) -> list[Suggestion]:
    folder = Path(command.folder)
    try:
        entries = [entry for entry in sorted(folder.iterdir())[:MAX_LISTED] if entry.is_file()]
    except OSError:
        return []
    if not entries:
        return []
    groups: dict[str, int] = {}
    for entry in entries:
        for kind in ("executable", "image", "audio", "video", "archive", "capture", "pdf"):
            if kind in _kinds(entry):
                groups[kind] = groups.get(kind, 0) + 1
                break
    summary = ", ".join(f"{count} {kind}" for kind, count in groups.items()) or "text files"
    return [
        _offer(
            "Analyse this folder with Athena",
            f"athena ctf analyze {_q(str(folder))}",
            f"It has {len(entries)} files: {summary}. Athena reads them for flags and clues, "
            "without running anything.",
        )
    ]


def _strings(command: Command, words: list[str]) -> list[Suggestion]:
    target = words[-1] if len(words) > 1 else "FILE"
    return [
        _offer(
            "Search the strings for flags and secrets",
            f"strings -a -n 6 {_q(target)} | grep -iE 'flag|ctf|pass|key|secret|\\{{'",
            "Narrows the output down to the lines most likely to matter.",
        ),
        _offer(
            "Also read UTF-16 strings",
            f"strings -a -el {_q(target)}",
            "Windows files often store text as UTF-16, which plain strings misses.",
        ),
    ]


def _binwalk(command: Command, words: list[str]) -> list[Suggestion]:
    target = words[-1] if len(words) > 1 else "FILE"
    if "-e" in words or "--extract" in words:
        return [
            _offer(
                "Look at what was extracted",
                "find extractions -type f | head -50 && file extractions/*/* 2>/dev/null | head",
                "binwalk puts what it extracts in an extractions folder.",
            )
        ]
    return [
        _offer(
            "Extract what binwalk found",
            f"binwalk -e {_q(target)}",
            "Writes each embedded file to a folder. Do this in a VM if you don't trust the file.",
        )
    ]


def _steghide(command: Command, words: list[str]) -> list[Suggestion]:
    target = next((w for i, w in enumerate(words) if i and words[i - 1] == "-sf"), "FILE")
    if not command.failed:
        return []
    return [
        _offer(
            "Crack the steghide passphrase with stegseek",
            f"stegseek {_q(target)} {_wordlist('passwords')}",
            "The passphrase was wrong. stegseek tries a whole wordlist in seconds.",
        )
    ]


def _archive(command: Command, words: list[str]) -> list[Suggestion]:
    target = next((w for w in words[1:] if not w.startswith("-")), "FILE")
    if not command.failed:
        return []
    script = (
        f"zip2john {_q(target)} > archive.hash\n"
        f"john --wordlist={_wordlist('passwords')} archive.hash\n"
        "john --show archive.hash"
    )
    return [
        _offer(
            "Crack the archive's password",
            script,
            "If it failed because it's encrypted, john can usually crack a CTF's password with "
            "a wordlist. Use 7z2john for 7z files, rar2john for RAR.",
        )
    ]


def _cracker(command: Command, words: list[str]) -> list[Suggestion]:
    target = words[-1] if len(words) > 1 else "HASHFILE"
    show = "john --show" if words[0].endswith("john") else "hashcat --show"
    return [
        _offer(
            "Show what was cracked",
            f"{show} {_q(target)}",
            "Cracked passwords are saved, and this prints them, even after the run ends.",
        )
    ]


def _web(command: Command, words: list[str]) -> list[Suggestion]:
    urls = [w for w in words if re.match(r"https?://", w)]
    if not urls:
        return []
    url = urls[0]
    return [
        _offer(
            "Inspect it with Athena",
            f"athena web inspect {_q(url)}",
            "Reads the page's headers, cookies, comments and common files like robots.txt. "
            "It asks first if the host isn't in your scope.",
        ),
        _offer(
            "See the headers too",
            f"curl -i {_q(url)}",
            "Headers and cookies often hold clues that the page itself doesn't show.",
        ),
    ]


def _nmap(command: Command, words: list[str]) -> list[Suggestion]:
    hosts = [w for w in words[1:] if not w.startswith("-") and re.match(r"[\w.-]+$", w)]
    if not hosts:
        return []
    host = hosts[-1]
    return [
        _offer(
            "Look at its website, if it has one",
            f"athena web inspect http://{host}/",
            "If port 80, 443 or 8080 was open, there's likely a web challenge. Use the right port.",
        ),
        _offer(
            "Find versions and run default scripts",
            f"nmap -sC -sV {_q(host)}",
            "Version numbers are what you search for known vulnerabilities.",
            "low",
        ),
    ]


def _netcat(command: Command, words: list[str]) -> list[Suggestion]:
    args = [w for w in words[1:] if not w.startswith("-")]
    if len(args) < 2:
        return []
    host, port = args[0], args[1]
    script = (
        "cat > solve.py <<'EOF'\n"
        "from pwn import *\n\n"
        f"io = remote({host!r}, {port})\n"
        "print(io.recvuntil(b':', timeout=5).decode(errors='replace'))\n"
        "io.sendline(b'hello')\n"
        "io.interactive()\n"
        "EOF\n"
        "python3 solve.py"
    )
    return [
        _offer(
            "Start a pwntools script for this service",
            script,
            "Scripting the connection lets you send exact bytes and repeat attempts quickly.",
        )
    ]


def _run_binary(command: Command, words: list[str]) -> list[Suggestion]:
    target = words[0]
    return [
        _offer(
            "Check its protections first",
            f"checksec --file={_q(target)}",
            "Running challenge binaries is risky outside a VM. The protections tell you which "
            "attack to try.",
        ),
        _offer(
            "Analyse it with Athena",
            f"athena ctf analyze {_q(target)}",
            "Reads it for strings, protections and clues, without running it.",
        ),
    ]


def _git(command: Command, words: list[str]) -> list[Suggestion]:
    if len(words) < 2 or words[1] != "clone":
        return []
    return [
        _offer(
            "Look through the whole history",
            "git log --all --oneline --stat | head -60 && git stash list",
            "Deleted secrets often survive in old commits, other branches and stashes.",
        )
    ]


def _base64(command: Command, words: list[str]) -> list[Suggestion]:
    if not command.failed:
        return []
    return [
        _offer(
            "Let Athena work out the encoding",
            'athena decode auto "$(cat FILE)"',
            "It may not be plain base64. Athena tries base64url, hex, base32 and more.",
        )
    ]


_HANDLERS = {
    "cd": _cd,
    "strings": _strings,
    "binwalk": _binwalk,
    "steghide": _steghide,
    "unzip": _archive,
    "7z": _archive,
    "7za": _archive,
    "john": _cracker,
    "hashcat": _cracker,
    "curl": _web,
    "wget": _web,
    "nmap": _nmap,
    "nc": _netcat,
    "ncat": _netcat,
    "netcat": _netcat,
    "git": _git,
    "base64": _base64,
}


# ---- by file


def _about_file(file: Path, program: str) -> list[Suggestion]:
    kinds = _kinds(file)
    if not kinds:
        return []
    parts: dict[str, tuple[str, str]] = {}
    for name in RECIPE_SECTIONS:
        for recipe in recipes.load_section(name).enabled():
            if recipe.applies_to(kinds) and not recipe.missing_programs():
                if recipe.when and not recipe.missing_wordlists() and recipe.name != "flags":
                    # The same recipe in both sections is only added once.
                    parts.setdefault(recipe.name, (recipe.title, recipe.script_for_you(file)))
    lines = ["#!/usr/bin/env bash", f"# Ideas for {file.name}. Read each line before running it."]
    for title, script in parts.values():
        lines += ["", f"# {title}", script]
    found = []
    if len(lines) > 2:
        named = sorted(kinds & _MAIN_KINDS) or ["file"]
        found.append(
            _offer(
                f"A script of things to try on {file.name}",
                "\n".join(lines),
                f"Built from your CTF and steg recipes for this kind of file ({', '.join(named)}).",
            )
        )
    if program != "athena":
        found.append(
            _offer(
                f"Analyse {file.name} with Athena",
                f"athena ctf analyze {_q(str(file))}",
                "Reads it for flags and clues without running it, and runs your recipes in a "
                "sandbox.",
                "low",
            )
        )
    return found


# ---- from your recent commands


def _from_history(history: list[Command], latest: Command) -> list[Suggestion]:
    """Offer to turn the last few successful commands on one file into a recipe."""
    files = _files(latest, _words(latest.text))
    if not files or latest.failed:
        return []
    target = files[0]
    steps = []
    for command in history:
        if command.failed:
            continue
        words = _words(command.text)
        if target in _files(command, words):
            line = command.text
            for form in {str(target), target.name, _q(str(target)), _q(target.name)}:
                line = line.replace(form, "{file}")
            if "{file}" in line and line not in steps:
                steps.append(line)
    if len(steps) < 2:
        return []
    kinds = sorted(_kinds(target) & _MAIN_KINDS)
    recipe = "\n".join(
        [
            f"# athena: title = My steps for {', '.join(kinds) or 'files like this'}",
            "# athena: about = Made from commands you ran. Edit it to suit.",
            *steps,
        ]
    )
    try:
        recipes.parse(recipe, Path("mine.sh"), "ctf", builtin=False)
    except recipes.RecipeError:
        return []
    return [
        Suggestion(
            TOOL,
            f"Save your last {len(steps)} steps as a recipe",
            SAVE_RECIPE,
            recipe,
            "Athena will run them on every matching file in future scans, in its sandbox.",
            "low",
        )
    ]


_MAIN_KINDS = {"jpeg", "png", "gif", "bmp", "wav", "mp3", "mp4", "zip", "elf", "pdf", "pcap"}
