"""What to try next for the commands people use on challenges. The engine is core.cli_assist."""

import functools
import json
import os
import re
import shutil
from pathlib import Path

from athena.core import cli_assist, distro, filetypes, recipes
from athena.core.cli_assist import (
    MAX_FILES,
    MAX_LISTED,
    _existing,
    _kinds,
    _offer,
    _own_recipe,
    _q,
    _script,
    _shown,
)
from athena.core.sanitize import sanitize
from athena.core.suggestion import Suggestion
from athena.core.terminal import Command
from athena.domains.ctf import context_words, flags, wordlists

RECIPE_SECTIONS = ("ctf", "steg")
# CTF ideas fire on everyday commands like curl and git clone, which is noise on a machine used
# for other work. So they start off, and folder_hint says when a folder looks like a challenge.
ON_BY_DEFAULT = False
NAMES_FILE = (
    Path(__file__).resolve().parent.parent.parent / "parts" / "ctf" / "challenge_names.json"
)
# Enough to recognise a challenge folder without slowing down on a huge one, like ~/Downloads.
MAX_NAMES = 200
# The folder itself and the two above it, like ~/ctf/picoctf-2026/forensics.
FOLDER_DEPTH = 3
_FLAG_FILE = re.compile(r"flag\d*(?:[._-].*)?")
_SPLIT = re.compile(r"[^a-z0-9]+")
_EXTRACTORS = {"unzip", "7z", "7za", "tar", "binwalk", "foremost", "gunzip", "bunzip2", "unxz"}
# The package that has each common CTF tool, for when a command isn't found. Each name was checked
# to ship that program, in the package lists of Fedora 45, Debian 13 and Ubuntu 24.04 (apt), Arch
# and openSUSE Tumbleweed. A distribution is left out where it doesn't package the tool: Fedora's
# and Debian's john have no zip2john, for example. Nothing is guessed.
PACKAGES = {
    "binwalk": {"fedora": "binwalk", "debian": "binwalk", "arch": "binwalk", "suse": "binwalk"},
    "steghide": {"fedora": "steghide", "debian": "steghide"},
    "exiftool": {
        "fedora": "perl-Image-ExifTool",
        "debian": "libimage-exiftool-perl",
        "arch": "perl-image-exiftool",
        "suse": "exiftool",
    },
    "john": {"fedora": "john", "debian": "john", "arch": "john", "suse": "john"},
    "zip2john": {"arch": "john", "suse": "john"},
    "hashcat": {"fedora": "hashcat", "debian": "hashcat", "arch": "hashcat", "suse": "hashcat"},
    "nmap": {"fedora": "nmap", "debian": "nmap", "arch": "nmap", "suse": "nmap"},
    "tshark": {
        "fedora": "wireshark-cli",
        "debian": "tshark",
        "arch": "wireshark-cli",
        "suse": "wireshark",
    },
    "wireshark": {
        "fedora": "wireshark",
        "debian": "wireshark",
        "arch": "wireshark-qt",
        "suse": "wireshark-ui-qt",
    },
    "gdb": {"fedora": "gdb", "debian": "gdb", "arch": "gdb", "suse": "gdb"},
    "checksec": {
        "fedora": "checksec",
        "debian": "checksec",
        "arch": "checksec",
        "suse": "checksec",
    },
    "radare2": {"fedora": "radare2", "arch": "radare2", "suse": "radare2"},
    "r2": {"fedora": "radare2", "arch": "radare2", "suse": "radare2"},
    "pngcheck": {"fedora": "pngcheck", "debian": "pngcheck", "suse": "pngcheck"},
    "foremost": {"fedora": "foremost", "debian": "foremost", "arch": "foremost"},
    "sqlmap": {"debian": "sqlmap", "arch": "sqlmap"},
    "gobuster": {"fedora": "gobuster", "debian": "gobuster", "arch": "gobuster"},
    "xxd": {"fedora": "xxd", "debian": "xxd", "arch": "tinyxxd", "suse": "xxd"},
    "sox": {"fedora": "sox", "debian": "sox", "arch": "sox", "suse": "sox"},
    "ffmpeg": {"fedora": "ffmpeg-free", "debian": "ffmpeg", "arch": "ffmpeg", "suse": "ffmpeg"},
}
# Ways to get a tool that work on any distribution, used when its package isn't listed above.
ELSEWHERE = {
    "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
    "stegseek": "Download it from https://github.com/RickdeJager/stegseek/releases",
    "zsteg": "gem install --user-install zsteg",
    "pwn": "pipx install pwntools",
    "ghidra": "flatpak install flathub org.ghidra_sre.Ghidra",
    "sqlmap": "pipx install sqlmap",
    "zip2john": "Get John the Ripper's jumbo version, which has zip2john: "
    "https://github.com/openwall/john/blob/bleeding-jumbo/doc/INSTALL",
}


def _extracts(program: str, words: list[str]) -> bool:
    """Whether it wrote files out, rather than only listing or looking for them."""
    if program not in _EXTRACTORS:
        return False
    options = words[1:]
    if program == "binwalk":
        return any(w in ("-e", "--extract", "-eM", "-Me") for w in options)
    if program == "unzip":
        return "-l" not in options and "-t" not in options
    if program == "tar":
        return bool(options) and "x" in options[0] or "--extract" in options
    if program in ("7z", "7za"):
        return bool(options) and options[0] in ("x", "e")
    return True


def _wordlist(kind: str) -> str:
    chosen = wordlists.chosen(kind)
    return _q(str(chosen)) if chosen else f"$(athena wordlists path {kind})"


def on_command(
    command: Command, words: list[str], program: str, files: list[Path], used: set[str]
) -> list[Suggestion]:
    found: list[Suggestion] = []
    if command.exit_code == 127 or (command.failed and shutil.which(program) is None):
        found += _not_found(program)
    handler = _run_binary if words[0].startswith("./") else _HANDLERS.get(program)
    if handler:
        found += handler(command, words)
    found += _mismatches(files if program not in ("ls", "cd") else _folder_files(command), command)
    if _extracts(program, words) and not command.failed:
        found += _extracted(command, words)
    worth = [file for file in files if not file.name.casefold().startswith("readme")]
    for file in worth[:MAX_FILES]:
        found += _about_file(file, used, command.folder)
    return found


@functools.cache
def _names() -> tuple[frozenset[str], frozenset[str], tuple[str, ...]]:
    """The words, whole names and extensions that make a folder look like a challenge."""
    try:
        data = json.loads(NAMES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    words = {str(word).casefold() for word in data.get("words", [])}
    # A competition's flag prefix, like picoctf or htb, is a good sign too. "flag" is left out,
    # since it's an ordinary word in names like red-flag: flag files are matched on their own.
    words |= {prefix for prefix in flags.KNOWN_PREFIXES if prefix != "flag"}
    whole = frozenset(str(name).casefold() for name in data.get("whole_names", []))
    endings = tuple(str(end).casefold() for end in data.get("extensions", []))
    return frozenset(words), whole, endings


def challenge_name(name: str) -> bool:
    """Whether one file or folder name is a sign of a CTF challenge."""
    words, whole, endings = _names()
    name = name.casefold()
    if name in whole or _FLAG_FILE.fullmatch(name) or name.endswith(endings):
        return True
    return any(word in words for word in _SPLIT.split(name) if word)


def folder_hint(folder: Path) -> str:
    """Why this folder looks like a CTF challenge, or "" if it doesn't.

    It reads names only: the folder's own, the two above it (stopping at your home folder),
    and up to MAX_NAMES entries inside. No file is opened, or even looked at with stat.
    """
    home = Path.home()
    for place in [folder, *folder.parents][:FOLDER_DEPTH]:
        if place == home or place in home.parents or not place.name:
            break
        if challenge_name(place.name):
            return f'This folder looks like a CTF challenge, from the name "{_short(place.name)}".'
    try:
        with os.scandir(folder) as entries:
            for count, entry in enumerate(entries):
                if count >= MAX_NAMES:
                    break
                if challenge_name(entry.name):
                    return (
                        "This folder looks like a CTF challenge: it has "
                        f'"{_short(entry.name)}" in it.'
                    )
    except OSError:
        return ""
    return ""


def _short(name: str) -> str:
    name = sanitize(name)
    return name if len(name) <= 40 else name[:40] + "..."


# ---- by program


def install_hint(program: str, machine: distro.Distro | None = None) -> str:
    """How to install a CTF tool on this machine, or "" if Athena doesn't know for sure."""
    machine = machine or distro.current()
    names = PACKAGES.get(program, {})
    if machine.names in names:
        return distro.install_command(names[machine.names], machine)
    return ELSEWHERE.get(program, "")


def _not_found(program: str) -> list[Suggestion]:
    install = install_hint(program)
    if install:
        return [_offer(f"Install {program}", install, f"{program} isn't installed.")]
    # The Linux part finds the package for any program. Without it, do that here.
    if "linux" in cli_assist.active_parts():
        return []
    search, note = distro.find_package(program, distro.current())
    if not search or not re.fullmatch(r"[A-Za-z0-9._+-]+", program):
        return []
    return [
        _offer(
            f"Find which package has {program}",
            search,
            f"The command wasn't found. This finds the package that provides it. {note}",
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
    file = _existing(command, target)
    search = "strings -a -n 6 {file} | grep -iE 'flag|ctf|pass|key|secret|\\{'"
    utf16 = "strings -a -el {file}"
    return [
        _offer(
            "Search the strings for flags and secrets",
            search.replace("{file}", _q(target)),
            "Narrows the output down to the lines most likely to matter.",
            runs=_script("strings", "Strings search", search, "strings") if file else (),
            file=file,
        ),
        _offer(
            "Also read UTF-16 strings",
            utf16.replace("{file}", _q(target)),
            "Windows files often store text as UTF-16, which plain strings misses.",
            runs=_script("utf16", "UTF-16 strings", utf16, "strings") if file else (),
            file=file,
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
    file = _existing(command, target)
    # In the sandbox, /work/out is the one place whose files are copied out for you to look at.
    extract = "binwalk -e -C /work/out {file}\nfind /work/out -type f | head -50"
    return [
        _offer(
            "Extract what binwalk found",
            f"binwalk -e {_q(target)}",
            "Writes each embedded file to a folder. Do this in a VM if you don't trust the file. "
            "Running it here is safe: it stays in the sandbox, and only copies come out.",
            runs=_script("binwalk", "Extract with binwalk", extract, "binwalk") if file else (),
            file=file,
        )
    ]


def _steghide(command: Command, words: list[str]) -> list[Suggestion]:
    target = next((w for i, w in enumerate(words) if i and words[i - 1] == "-sf"), "FILE")
    if not command.failed:
        return []
    found = []
    path = Path(command.folder) / target
    file = _existing(command, target)
    if path.is_file():
        guesses = context_words.words_for(path)[:24]
        if guesses:
            listed = " ".join(_q(word) for word in guesses)
            found.append(
                _offer(
                    "Try words from the challenge as the passphrase",
                    f"for p in {listed}; do\n"
                    f'  steghide extract -sf {_q(target)} -p "$p" -f -q 2>/dev/null '
                    '&& echo "Passphrase: $p" && break\n'
                    "done",
                    "The passphrase is often in plain sight: the file name, its metadata, or "
                    "the challenge text. These come from all three, in a few capitalisations. "
                    "Read the metadata yourself too: exiftool " + _q(target),
                    runs=_own_recipe("ctf", "steghide-guesses") if file else (),
                    file=file,
                )
            )
    return found + [
        _offer(
            "Crack the steghide passphrase with stegseek",
            f"stegseek {_q(target)} {_wordlist('passwords')}",
            "The passphrase was wrong. stegseek tries a whole wordlist in seconds.",
            runs=_own_recipe("steg", "stegseek") if file else (),
            file=file,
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
    file = _existing(command, target)
    crack = (
        "zip2john {file} > archive.hash\n"
        "john --wordlist={wordlist:passwords} archive.hash\n"
        "john --show archive.hash"
    )
    runs = _script("crack", "Crack the archive", crack, "zip2john", "john", timeout=180)
    return [
        _offer(
            "Crack the archive's password",
            script,
            "If it failed because it's encrypted, john can usually crack a CTF's password with "
            "a wordlist. Use 7z2john for 7z files, rar2john for RAR.",
            runs=runs if file else (),
            file=file,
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
    file = _existing(command, target)
    check = "checksec --file={file}"
    return [
        _offer(
            "Check its protections first",
            f"checksec --file={_q(target)}",
            "Running challenge binaries is risky outside a VM. The protections tell you which "
            "attack to try.",
            # This only reads the file. Recipes can never run it.
            runs=_script("checksec", "Check protections", check, "checksec") if file else (),
            file=file,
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


def _folder_files(command: Command) -> list[Path]:
    try:
        return [p for p in sorted(Path(command.folder).iterdir())[:MAX_LISTED] if p.is_file()]
    except OSError:
        return []


def _mismatches(files: list[Path], command: Command) -> list[Suggestion]:
    """Files whose extension says one thing and whose first bytes say another."""
    found = []
    for file in files[:MAX_LISTED]:
        try:
            with open(file, "rb") as source:
                head = source.read(filetypes.HEAD_BYTES)
        except OSError:
            continue
        lie = filetypes.mismatch(file.name, head)
        if lie:
            promised, really = lie
            shown = _shown(file, command.folder)
            check = f"file {shown}"
            script = "file {file}"
            needs = ["file"]
            if "ZIP" in really:
                check += f" && unzip -l {shown}"
                script += " && unzip -l {file}"
                needs.append("unzip")
            elif "tar" in really:
                check += f" && tar -tvf {shown}"
                script += " && tar -tvf {file}"
                needs.append("tar")
            real = None if file.is_symlink() else file
            found.append(
                _offer(
                    f"{file.name} is really {really}, not {promised}",
                    check,
                    "Its name says one thing, but its first bytes (the magic bytes that tools "
                    "like 'file' read) say another. Treat it as what it really is.",
                    runs=_script("what-is-it", "What it really is", script, *needs) if real else (),
                    file=real,
                )
            )
    return found[:3]


def _extracted(command: Command, words: list[str]) -> list[Suggestion]:
    return [
        _offer(
            "Analyse what came out",
            "athena ctf analyze -r .",
            "Extracted files can hide more layers: another archive, an image, or the flag "
            "itself. Athena reads them all without running anything.",
        )
    ]


def _about_file(file: Path, used: set[str], folder: str = "") -> list[Suggestion]:
    kinds = _kinds(file)
    if not kinds:
        return []
    parts: dict[str, tuple[str, str]] = {}
    usable: dict[str, recipes.Recipe] = {}
    for name in RECIPE_SECTIONS:
        for recipe in recipes.load_section(name).enabled():
            # Tools you've already used on this file have nothing new to tell you.
            fresh = not set(recipe.needs) & used
            if fresh and recipe.applies_to(kinds) and not recipe.missing_programs():
                if recipe.when and not recipe.missing_wordlists() and recipe.name != "flags":
                    # The same recipe in both sections is only added once.
                    script = recipe.script_for_you(file)
                    if folder:
                        script = script.replace(_q(str(file)), _shown(file, folder))
                    parts.setdefault(recipe.name, (recipe.title, script))
                    usable.setdefault(recipe.name, recipe)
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
                runs=tuple(usable.values()),
                file=file,
            )
        )
    if "athena" not in used:
        found.append(
            _offer(
                f"Analyse {file.name} with Athena",
                f"athena ctf analyze {_shown(file, folder) if folder else _q(str(file))}",
                "Reads it for flags and clues without running it, and runs your recipes in a "
                "sandbox.",
                "low",
            )
        )
    return found


_MAIN_KINDS = {"jpeg", "png", "gif", "bmp", "wav", "mp3", "mp4", "zip", "elf", "pdf", "pcap"}
