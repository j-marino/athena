"""Suggests commands and short scripts from what you run in your terminal.

It looks at the command, whether it failed, and any files it mentions, which it identifies by
reading their first bytes. Suggestions are commands to copy, each with why it might help.

Nothing runs by itself. Suggestions that work on one file can also be run when a person presses
Run, through run_suggestion. That only ever uses the recipe sandbox: no network, no home folder,
and the file read-only. Anything needing more than that, like installing a program or connecting
to a server, stays copy-only. What runs is written here with {file}, not built from the command you
typed, so a strange file name or command can't add anything to it.
"""

import re
import shlex
import shutil
import threading
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path

from athena.core import context_words, filetypes, recipe_scan, recipes, sandbox, wordlists
from athena.core.findings import Finding
from athena.core.sanitize import sanitize
from athena.core.suggestion import COPY, Suggestion
from athena.core.terminal import Command

TOOL = "assist"
SAVE_RECIPE = "save_recipe"
MAX_FILES = 3
MAX_SUGGESTIONS = 8
MAX_LISTED = 200
RECIPE_SECTIONS = ("ctf", "steg")
_GLOB = re.compile(r"[*?\[]")
# Commands that only look at things, or are Athena, which don't belong in a recipe of your steps.
_NOT_STEPS = {
    "athena",
    "cat",
    "less",
    "more",
    "head",
    "tail",
    "ls",
    "cd",
    "vim",
    "vi",
    "nano",
    "echo",
    "rm",
    "cp",
    "mv",
    "clear",
    "man",
    "open",
    "xdg-open",
    "code",
    "history",
}
_EXTRACTORS = {"unzip", "7z", "7za", "tar", "binwalk", "foremost", "gunzip", "bunzip2", "unxz"}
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
    files = _files(command, words)
    found += _mismatches(files if program not in ("ls", "cd") else _folder_files(command), command)
    if program in _EXTRACTORS and not command.failed:
        found += _extracted(command, words)
    worth = [file for file in files if not file.name.casefold().startswith("readme")]
    for file in worth[:MAX_FILES]:
        found += _about_file(file, program, command.folder)
    found += _from_history(history, command)
    unique: dict[str, Suggestion] = {}
    for item in found:
        unique.setdefault(item.payload or item.title, item)
    return list(unique.values())[:MAX_SUGGESTIONS]


def _offer(
    title: str,
    command: str,
    why: str,
    confidence: str = "high",
    runs: tuple[recipes.Recipe, ...] = (),
    file: Path | None = None,
) -> Suggestion:
    run_file = str(file) if runs and file else ""
    return Suggestion(
        TOOL, title, COPY, command, why, confidence, runs if run_file else (), run_file
    )


def _script(name: str, title: str, body: str, *needs: str, timeout: int = 60) -> tuple:
    """A suggestion's script for the sandbox, or nothing if it can't run here.

    It goes through the same checks as any recipe, including refusing to run the file itself.
    """
    text = (
        f"# athena: title = {title}\n"
        f"# athena: needs = {' '.join(needs)}\n"
        f"# athena: timeout = {timeout}\n"
        f"{body}"
    )
    recipe = recipes.parse(text, Path(f"suggested-{name}.sh"), "ctf", builtin=False)
    return () if recipe.missing_programs() or recipe.missing_wordlists() else (recipe,)


def _own_recipe(section: str, name: str) -> tuple:
    """One of the section's recipes, or nothing if it's off or can't run here."""
    recipe = recipes.load_section(section).get(name)
    if recipe and recipe.enabled and not recipe.missing_programs():
        return () if recipe.missing_wordlists() else (recipe,)
    return ()


def _existing(command: Command, word: str) -> Path | None:
    """The real file a command's word names, if it does. Links aren't followed into a run."""
    path = Path(word).expanduser()
    path = path if path.is_absolute() else Path(command.folder) / path
    try:
        return path if path.is_file() and not path.is_symlink() else None
    except OSError:
        return None


def run_suggestion(
    suggestion: Suggestion, stop: threading.Event | None = None
) -> Iterator[Finding]:
    """Run a suggestion in the sandbox, because a person chose to. Never call this on your own.

    Its output is checked for flags and kept in the CTF history, like a recipe's. Without
    bubblewrap nothing runs, and it says so.
    """
    file = Path(suggestion.run_file)
    name = sanitize(file.name)
    if not suggestion.runs or not file.is_file() or file.is_symlink():
        yield Finding(name, "warning", "misc", "It can't run", "That file is no longer there.")
        return
    if not sandbox.available():
        yield Finding(name, "warning", "misc", "It didn't run", recipe_scan.NO_SANDBOX)
        return
    stop = stop or threading.Event()
    # You asked for this one, so all of its output is shown, even from recipes that hide it.
    jobs = (recipe_scan.Job(replace(r, show="always"), file, name) for r in suggestion.runs)
    empty = True
    for finding in recipe_scan.run_jobs("ctf", jobs, "", stop):
        empty = False
        yield finding
    if empty and not stop.is_set():
        yield Finding(
            name,
            "output",
            "misc",
            "It printed nothing",
            "It finished without any output, so there's nothing to see from this one.",
        )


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
        # The shell expanded wildcards like *.jpg before running, so do the same.
        matches = sorted(path.parent.glob(path.name))[:MAX_LISTED] if _GLOB.search(word) else [path]
        for match in matches:
            try:
                if match.is_file() and not match.is_symlink() and match not in files:
                    files.append(match)
            except OSError:
                continue
    return files


def _shown(path: Path, folder: str) -> str:
    """A path as short as possible: relative to where you are, if it's inside it."""
    try:
        return _q(str(path.relative_to(folder)))
    except ValueError:
        return _q(str(path))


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


def _about_file(file: Path, program: str, folder: str = "") -> list[Suggestion]:
    kinds = _kinds(file)
    if not kinds:
        return []
    parts: dict[str, tuple[str, str]] = {}
    usable: dict[str, recipes.Recipe] = {}
    for name in RECIPE_SECTIONS:
        for recipe in recipes.load_section(name).enabled():
            if recipe.applies_to(kinds) and not recipe.missing_programs():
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
    if program != "athena":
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


# ---- from your recent commands


def _from_history(history: list[Command], latest: Command) -> list[Suggestion]:
    """Offer to turn the last few successful commands on one file into a recipe."""
    latest_words = _words(latest.text)
    files = _files(latest, latest_words)
    if not files or latest.failed or not latest_words or Path(latest_words[0]).name in _NOT_STEPS:
        return []
    target = files[0]
    steps = []
    for command in history:
        if command.failed:
            continue
        words = _words(command.text)
        if not words or Path(words[0]).name in _NOT_STEPS:
            continue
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
