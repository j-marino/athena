"""What to try when an ordinary command fails: not found, not allowed, or a common tool's error.

The assistant only ever sees the command, its exit code and the folder it ran in, never its output.
So each idea here comes from those, or from facts Athena can check without running anything: whether
a file exists, its permissions and first line, and the small files git keeps in .git. When an idea
only might be the cause, it says so and is marked low confidence. Every command is for a person to
copy. None of them can be run from the assistant, since they need your files, root or the network.
"""

import os
import re
import stat
from pathlib import Path

from athena.core import distro
from athena.core.cli_assist import _offer, _q
from athena.core.suggestion import Suggestion
from athena.core.terminal import Command
from athena.safety import probe

MAX_PATH_NAMES = 20_000
# Folders where a file belongs to the system, so changing it needs root.
_SYSTEM = ("/etc/", "/usr/", "/var/", "/opt/", "/boot/", "/srv/", "/root/", "/lib", "/bin", "/sbin")
_REDIRECT = re.compile(r"(?<![0-9&>])(>>?)\s*([^\s|&;<>]+)\s*$")


def on_command(
    command: Command, words: list[str], program: str, files: list[Path], used: set[str]
) -> list[Suggestion]:
    found: list[Suggestion] = []
    target = _program_file(command, words[0]) if "/" in words[0] else None
    if target is not None:
        found += _run_a_file(command, words[0], target)
    elif command.exit_code == 127:
        found += _not_found(program)
    if command.failed:
        found += _redirect(command)
        found += _permissions(command, words)
        handler = _HANDLERS.get(program)
        if handler:
            found += handler(command, words)
    return found


# ---- commands that aren't found, or can't run


def _not_found(program: str) -> list[Suggestion]:
    if not probe.valid_program(program):
        return []
    found = []
    close = _close_command(program)
    if close:
        found.append(
            _offer(
                f"Did you mean {close}?",
                close,
                f"There's no {program} command here, but {close} is installed: the same letters "
                "with two swapped. Check the spelling, then run it again.",
            )
        )
    machine = distro.current()
    search, note = distro.find_package(program, machine)
    if search:
        found.append(
            _offer(
                f"Find which package has {program}",
                search,
                f"Exit code 127 means the shell couldn't find a program called {program}. It may "
                f"not be installed yet. This asks your package manager which package has it. "
                f"{note}",
                "low",
            )
        )
    return found


def _close_command(program: str) -> str:
    """An installed command that's the same name with two letters swapped, like git for gti.

    Only swaps count. A letter more or less is often a different program that just isn't
    installed, like htop and top, so suggesting it would be wrong.
    """
    if len(program) < 3:
        return ""
    names: set[str] = set()
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        try:
            with os.scandir(folder or ".") as entries:
                for entry in entries:
                    names.add(entry.name)
                    if len(names) > MAX_PATH_NAMES:
                        break
        except OSError:
            continue
    for index in range(len(program) - 1):
        swapped = program[:index] + program[index + 1] + program[index] + program[index + 2 :]
        if swapped != program and swapped in names:
            return swapped
    return ""


def _program_file(command: Command, word: str) -> Path | None:
    path = Path(word).expanduser()
    path = path if path.is_absolute() else Path(command.folder) / path
    try:
        return path if path.exists() else None
    except OSError:
        return None


def _run_a_file(command: Command, word: str, path: Path) -> list[Suggestion]:
    """A file you tried to run directly. Only its permissions and first line are read."""
    shown = _q(word)
    if path.is_dir():
        if not command.failed:
            return []
        return [
            _offer(
                f"{path.name} is a folder, not a program",
                f"cd {shown}",
                "A folder can't be run. To go into it, use cd. To see what's in it, use ls.",
            )
        ]
    try:
        info = path.stat()
    except OSError:
        return []
    if not command.failed:
        return []
    found = []
    if not info.st_mode & stat.S_IXUSR:
        found.append(
            _offer(
                f"{path.name} isn't marked as a program",
                f"ls -l {shown} && chmod u+x {shown}",
                "Exit code 126 means the file was found but couldn't be run. Linux only runs files "
                "with the execute (x) permission, and this one doesn't have it. ls -l shows its "
                "permissions, and chmod u+x lets you, its owner, run it. Only do this for a file "
                "you trust: running it can do anything you can.",
            )
        )
    line = _first_line(path)
    if line.startswith(b"#!"):
        interpreter = line[2:].strip().split(b" ")[0]
        if line.endswith(b"\r"):
            found.append(
                _offer(
                    f"{path.name} has Windows line endings",
                    f"sed -i 's/\\r$//' {shown}",
                    "Its first line ends with an invisible carriage return, which Windows editors "
                    "add. So Linux looks for a program whose name ends in it, and can't find one. "
                    "This removes them from every line. dos2unix does the same, if you have it.",
                )
            )
        elif interpreter and not Path(os.fsdecode(interpreter)).exists():
            name = os.fsdecode(interpreter)
            found.append(
                _offer(
                    f"The program on its first line isn't here: {name}",
                    f"head -n 1 {shown}",
                    "The first line of a script, starting with #!, names the program that runs "
                    f"it. There's nothing at {name} on this machine. Install it, or change that "
                    "line to where it really is: command -v shows where a program is.",
                )
            )
    return found


def _first_line(path: Path) -> bytes:
    try:
        with open(path, "rb") as source:
            return source.read(256).split(b"\n", 1)[0]
    except OSError:
        return b""


# ---- permissions


def _is_system(path: Path) -> bool:
    text = str(path)
    return any(text.startswith(folder) or text == folder.rstrip("/") for folder in _SYSTEM)


def _paths(command: Command, words: list[str]) -> list[Path]:
    found = []
    for word in words[1:]:
        if word.startswith("-") or len(word) > 400 or word in (">", ">>", "|"):
            continue
        path = Path(word).expanduser()
        path = path if path.is_absolute() else Path(command.folder) / path
        if path not in found:
            found.append(path)
    return found[:10]


def _permissions(command: Command, words: list[str]) -> list[Suggestion]:
    """A named file or folder that exists but that you can't read or open."""
    if words[0] in ("sudo", "doas") or command.text.lstrip().startswith(("sudo ", "doas ")):
        return []
    for path in _paths(command, words):
        try:
            exists = path.exists()
        except OSError:
            continue
        if not exists:
            continue
        folder = path.is_dir()
        allowed = os.access(path, os.R_OK | (os.X_OK if folder else 0))
        if allowed:
            continue
        kind = "folder" if folder else "file"
        shown = _q(str(path))
        why = (
            f"You don't have permission to {'open' if folder else 'read'} this {kind}. Linux gives "
            "each file an owner, a group, and what each may do: r to read, w to change, x to run "
            "(or, for a folder, to go in). ls -ld shows them, and namei -l shows every folder on "
            "the way, in case one of those is the problem."
        )
        if _is_system(path):
            why += (
                " It's a system file, so it's meant to need root. If you trust what you ran, run "
                "it again with sudo in front."
            )
        named = str(path) if len(str(path)) <= 40 else path.name
        return [_offer(f"You can't {'open' if folder else 'read'} {named}", _ls(shown), why)]
    return []


def _ls(shown: str) -> str:
    return f"ls -ld {shown} && namei -l {shown}"


def _redirect(command: Command) -> list[Suggestion]:
    """`sudo echo x > /etc/file` fails, because your shell opens the file, not sudo."""
    text = command.text.strip()
    match = _REDIRECT.search(text)
    if not match or "\n" in text:
        return []
    target = Path(match[2]).expanduser()
    target = target if target.is_absolute() else Path(command.folder) / target
    try:
        parent_ok = os.access(target.parent, os.W_OK)
        writable = os.access(target, os.W_OK) if target.exists() else parent_ok
    except OSError:
        return []
    if writable:
        return []
    left = text[: match.start()].rstrip()
    if left.startswith(("sudo ", "doas ")):
        left = left.split(" ", 1)[1].lstrip()
    if not left:
        return []
    tee = "tee -a" if match[1] == ">>" else "tee"
    how = "tee -a adds to the end, like >>." if match[1] == ">>" else "Like >, it replaces it."
    return [
        _offer(
            f"You can't write to {target.name}, and sudo wouldn't help there",
            f"{left} | sudo {tee} {_q(match[2])}",
            "Your shell opens the file after > itself, before the command starts, and your shell "
            "isn't running as root, even after sudo. sudo tee writes the file as root instead. "
            f"{how} Check the file name first.",
        )
    ]


# ---- systemctl


def _systemctl(command: Command, words: list[str]) -> list[Suggestion]:
    actions = ("start", "restart", "reload", "stop", "enable", "disable")
    action = next((w for w in words[1:] if not w.startswith("-")), "")
    if action not in actions:
        return []
    units = [w for w in words[words.index(action) + 1 :] if not w.startswith("-")]
    if not units or not re.fullmatch(r"[\w@.:\\-]+", units[0]):
        return []
    unit = units[0]
    user = "--user" in words
    scope = " --user" if user else ""
    elevated = command.text.lstrip().startswith(("sudo ", "doas "))
    if command.exit_code == 5:
        base = unit.split(".", 1)[0]
        return [
            _offer(
                f"There's no unit called {unit}",
                f"systemctl{scope} list-unit-files {_q(f'*{base}*')}",
                "Exit code 5 means systemd doesn't know that name. This lists the units with "
                "similar names. Services are often named after the package, like sshd or httpd, "
                "and a program you installed may not have one at all."
                + ("" if user else " If it's your own service, it may need --user."),
            )
        ]
    found = []
    if command.exit_code == 4 and not user and not elevated:
        found.append(
            _offer(
                f"{action.capitalize()} it as root",
                f"sudo systemctl {action} {_q(unit)}",
                "Changing a system service needs root, and exit code 4 usually means access was "
                "denied. Run it again with sudo, if you meant to change this service.",
            )
        )
    found += [
        _offer(
            f"See why {unit} didn't {action}",
            f"systemctl{scope} status {_q(unit)}",
            "Shows whether it's running, when it last stopped, and its last few log lines. "
            "Look for the first line that says failed or error.",
        ),
        _offer(
            f"Read {unit}'s full log",
            f"journalctl{scope} -xeu {_q(unit)}",
            "Its log from systemd's journal. -u picks the unit, -e jumps to the end, and -x adds "
            "explanations. The real error is usually just above the line saying it failed.",
        ),
    ]
    return found


# ---- ssh


def _ssh(command: Command, words: list[str]) -> list[Suggestion]:
    # Exit codes other than 255 come from the command run on the server, not from ssh.
    if command.exit_code != 255:
        return []
    options_with_values = set("bcDEeFIiJLlmOoPpQRSWw")
    host, key, index = "", "", 1
    while index < len(words):
        word = words[index]
        if word.startswith("-") and len(word) == 2 and word[1] in options_with_values:
            if word == "-i" and index + 1 < len(words):
                key = words[index + 1]
            index += 2
            continue
        if not word.startswith("-"):
            host = word
            break
        index += 1
    if not host or not re.fullmatch(r"[\w.@:\[\]-]+", host):
        return []
    found = []
    loose = _loose_key(command, key)
    if loose:
        found.append(
            _offer(
                f"Your key {loose.name} can be read by others, so ssh won't use it",
                f"chmod 600 {_q(str(loose))}",
                "ssh refuses a private key that other people on this machine could read, and says "
                "'UNPROTECTED PRIVATE KEY FILE'. chmod 600 makes it readable by you only.",
            )
        )
    name = host.rsplit("@", 1)[-1]
    found += [
        _offer(
            "See where the connection stops",
            f"ssh -v {_q(host)}",
            "Exit code 255 means ssh itself failed, before or while logging in. -v prints each "
            "step: finding the host, connecting, checking its key, then trying your keys and "
            "password. The last lines show which step failed.",
        ),
        _offer(
            "If it warned that the host key changed",
            f"ssh-keygen -R {_q(name)}",
            "Possibly the cause, if ssh said REMOTE HOST IDENTIFICATION HAS CHANGED. That's "
            "normal after a server is reinstalled, but it can also mean someone is in the "
            "middle. Only remove the old key if you know why it changed. This deletes it from "
            "~/.ssh/known_hosts, and ssh asks you to accept the new one next time.",
            "low",
        ),
    ]
    return found


def _loose_key(command: Command, key: str) -> Path | None:
    """A private key whose permissions let group or others read it. Only its mode is read."""
    ssh = Path.home() / ".ssh"
    if key:
        path = Path(key).expanduser()
        candidates = [path if path.is_absolute() else Path(command.folder) / path]
    else:
        candidates = [ssh / name for name in ("id_ed25519", "id_ecdsa", "id_rsa")]
    for path in candidates:
        try:
            mode = path.stat().st_mode
        except OSError:
            continue
        if stat.S_ISREG(mode) and mode & 0o077:
            return path
    return None


# ---- tar


def _tar(command: Command, words: list[str]) -> list[Suggestion]:
    options = [w for w in words[1:] if w.startswith("-")]
    first = words[1] if len(words) > 1 else ""
    letters = first.lstrip("-") if first and not first.startswith("--") else ""
    letters += "".join(w[1:] for w in options if not w.startswith("--"))
    longs = {w.split("=", 1)[0] for w in options if w.startswith("--")}
    reading = "x" in letters or "t" in letters or {"--extract", "--list", "--get"} & longs
    creating = "c" in letters or "--create" in longs
    named = "f" in letters or "--file" in longs
    if not (reading or creating):
        return []
    if not named:
        given = [w for w in words[2:] if not w.startswith("-")]
        name = _q(given[0]) if given and reading else "archive.tar.gz"
        example = f"tar -xf {name}" if reading else "tar -czf archive.tar.gz FOLDER"
        return [
            _offer(
                "Tell tar which file to use, with -f",
                example,
                "Without -f, tar reads from or writes to the terminal (once, a tape drive), and "
                "refuses. Put f last in the letters, straight before the file name, like -xf "
                "FILE.",
            )
        ]
    archive = _archive_name(words)
    if creating:
        if not archive:
            return []
        inputs = [w for w in words[2:] if not w.startswith("-") and w != archive]
        if not inputs:
            return [
                _offer(
                    "Say what to put in the archive",
                    f"tar -czf {_q(archive)} FOLDER",
                    "tar needs at least one file or folder to put in it, after the archive's name. "
                    "-c creates, -z compresses with gzip, and -f names the archive.",
                )
            ]
        return []
    path = Path(archive).expanduser() if archive else None
    if path and not path.is_absolute():
        path = Path(command.folder) / path
    try:
        size = path.stat().st_size if path and path.is_file() else None
    except OSError:
        size = None
    if path is None or size is None:
        return []
    shown = _q(archive)
    head = _first_bytes(path)
    if size == 0:
        return [
            _offer(
                f"{path.name} is empty",
                f"ls -l {shown}",
                "The file has nothing in it, so there's nothing to extract. If you downloaded it, "
                "the download probably failed. Try downloading it again.",
            )
        ]
    if head.startswith(b"PK\x03\x04"):
        return [
            _offer(
                f"{path.name} is a ZIP file, not a tar archive",
                f"unzip -l {shown}",
                "Its first bytes say it's a ZIP. tar can't open those. unzip -l lists what's in "
                "it, and unzip extracts it.",
            )
        ]
    if head.lstrip()[:15].lower().startswith((b"<!doctype html", b"<html")):
        return [
            _offer(
                f"{path.name} is a web page, not an archive",
                f"head -c 600 {shown}",
                "It starts like a web page. That usually means the download got an error or a "
                "login page instead of the file. Read the start of it, then check the link.",
            )
        ]
    return [
        _offer(
            "Check what the file really is",
            f"file {shown} && tar -tvf {shown} | head",
            "file reads its first bytes to say what it is. tar -t lists an archive without "
            "extracting it, so you can see whether it's complete. A download that stopped early "
            "gives 'Unexpected EOF'.",
            "low",
        )
    ]


def _archive_name(words: list[str]) -> str:
    for index, word in enumerate(words[1:], 1):
        if word.startswith("--file="):
            return word.split("=", 1)[1]
        if word == "--file" and index + 1 < len(words):
            return words[index + 1]
        cluster = word.lstrip("-") if not word.startswith("--") else ""
        if (index == 1 or word.startswith("-")) and cluster.endswith("f"):
            return words[index + 1] if index + 1 < len(words) else ""
    return ""


def _first_bytes(path: Path) -> bytes:
    try:
        with open(path, "rb") as source:
            return source.read(64)
    except OSError:
        return b""


# ---- git


def _git_dir(folder: str) -> Path | None:
    """The repository's .git folder, found by walking up from where the command ran."""
    here = Path(folder)
    for place in (here, *here.parents):
        candidate = place / ".git"
        try:
            if candidate.is_dir():
                return candidate
            if candidate.is_file():
                # A worktree or submodule: .git is a file pointing at the real folder.
                text = candidate.read_text(encoding="utf-8", errors="replace")[:4096]
                if text.startswith("gitdir:"):
                    real = Path(text.split(":", 1)[1].strip())
                    return real if real.is_absolute() else place / real
        except OSError:
            return None
    return None


def _git(command: Command, words: list[str]) -> list[Suggestion]:
    words = [w for w in words if w not in ("--no-pager", "-P")]
    sub = next((w for w in words[1:] if not w.startswith("-")), "")
    if not sub or sub in ("help", "version"):
        return []
    if sub == "clone":
        return _git_clone(command, words)
    if sub in ("init", "config", "ls-remote"):
        return []
    repo = _git_dir(command.folder)
    if repo is None:
        return [
            _offer(
                "This folder isn't in a git repository",
                "ls -a",
                "git looks for a .git folder here or in any folder above, and there isn't one. Go "
                "into the folder you cloned with cd, or start a new repository here with git init.",
            )
        ]
    found: list[Suggestion] = []
    if (repo / "MERGE_HEAD").exists() or (repo / "rebase-merge").exists():
        doing = "merge" if (repo / "MERGE_HEAD").exists() else "rebase"
        found.append(
            _offer(
                f"A {doing} is still in progress",
                "git status",
                f"git is stopped in the middle of a {doing}, usually because two changes "
                f"conflict. git status lists the files to fix. Edit each, then git add it, and "
                f"git {doing} --continue. git {doing} --abort puts everything back as it was.",
            )
        )
    if sub == "commit" and not _git_identity(repo):
        found.append(
            _offer(
                "Tell git who you are",
                'git config --global user.name "Your Name"\n'
                'git config --global user.email "you@example.com"',
                "git puts a name and email on every commit, and none is set. Use the email of "
                "your account on GitHub or wherever you push, if you want commits linked to it.",
            )
        )
    elif sub == "commit":
        found.append(
            _offer(
                "See what's ready to commit",
                "git status",
                "Possibly there was nothing to commit: git only commits changes you've added. "
                "git status shows changed files, and git add FILE adds one.",
                "low",
            )
        )
    elif sub == "push":
        branch = _branch(repo)
        if branch and not _has_upstream(repo, branch):
            found.append(
                _offer(
                    f"Push {branch} for the first time",
                    "git push -u origin HEAD",
                    f"The branch {branch} isn't linked to one on the server yet. -u makes the "
                    "link, so plain git push and git pull work from then on.",
                )
            )
        found.append(
            _offer(
                "Get the server's new commits first",
                "git pull --rebase && git push",
                "Possibly the cause, if it said rejected or fetch first: someone pushed since you "
                "last pulled. --rebase puts your commits after theirs. Don't use --force to get "
                "past this, since it would delete their work.",
                "low",
            )
        )
    elif sub == "pull":
        found.append(
            _offer(
                "See what's in the way",
                "git status",
                "Possibly you have changes git would overwrite, or a conflict. git stash puts your "
                "changes aside, then git pull, then git stash pop brings them back. If it asked "
                "how to reconcile divergent branches, git pull --rebase is the usual answer.",
                "low",
            )
        )
    elif sub in ("checkout", "switch"):
        found.append(
            _offer(
                "List the branches",
                "git branch -a",
                "Possibly the branch doesn't exist, or has another name: -a includes the server's "
                "branches too. If it said your changes would be overwritten, git stash puts them "
                "aside first.",
                "low",
            )
        )
    return found


def _git_clone(command: Command, words: list[str]) -> list[Suggestion]:
    args = [w for w in words[2:] if not w.startswith("-")]
    if not args:
        return []
    url = args[0]
    name = args[1] if len(args) > 1 else url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    name = name.removesuffix(".git")
    if name and "/" not in name:
        place = Path(command.folder) / name
        try:
            busy = place.is_dir() and any(place.iterdir())
        except OSError:
            busy = False
        if busy:
            return [
                _offer(
                    f"There's already a folder called {name}",
                    f"git clone {_q(url)} {_q(name + '-2')}",
                    "git won't clone into a folder that isn't empty. Give it another name, as "
                    "here, or look in the one that's there: it may be the clone from before.",
                )
            ]
    if re.match(r"[\w.-]+@[\w.-]+:", url):
        server = url.split(":", 1)[0]
        return [
            _offer(
                "Check that your ssh key works there",
                f"ssh -T {_q(server)}",
                "This address uses ssh, so the server needs your public key. ssh -T only logs in "
                "to say hello. If it's refused, add your key in the site's settings, or clone the "
                "https:// address instead.",
                "low",
            )
        ]
    return [
        _offer(
            "Check the address",
            f"git ls-remote {_q(url)} | head -3",
            "Possibly the address is wrong or private. This lists what's there without cloning. "
            "A private repository asks for a login, and sites like GitHub want a token, not your "
            "password.",
            "low",
        )
    ]


def _git_identity(repo: Path) -> bool:
    """Whether any git config file this repository reads sets user.email."""
    config_home = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    files = [repo / "config", Path.home() / ".gitconfig", Path(config_home) / "git" / "config"]
    if os.environ.get("GIT_AUTHOR_EMAIL") or os.environ.get("EMAIL"):
        return True
    for file in files:
        try:
            text = file.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            continue
        if re.search(r"(?im)^\s*email\s*=", text) or "[include" in text:
            # An include could set it anywhere, so don't claim it's missing.
            return True
    return False


def _branch(repo: Path) -> str:
    try:
        head = (repo / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    prefix = "ref: refs/heads/"
    return head[len(prefix) :] if head.startswith(prefix) else ""


def _has_upstream(repo: Path, branch: str) -> bool:
    """Whether .git/config links this branch to one on a server. Unreadable counts as yes."""
    config = repo / "config"
    if (repo / "commondir").is_file():
        try:
            common = (repo / "commondir").read_text(encoding="utf-8").strip()
            config = (repo / common / "config").resolve()
        except OSError:
            return True
    try:
        text = config.read_text(encoding="utf-8", errors="replace")[:200_000]
    except OSError:
        return True
    section = re.search(rf'(?ms)^\s*\[branch\s+"{re.escape(branch)}"\](.*?)(?=^\s*\[|\Z)', text)
    return bool(section and re.search(r"(?m)^\s*merge\s*=", section[1])) or "[include" in text


_HANDLERS = {"systemctl": _systemctl, "ssh": _ssh, "tar": _tar, "git": _git}
