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
import threading
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path

from athena.core import filetypes, parts, recipe_scan, recipes, sandbox, settings
from athena.core.findings import Finding
from athena.core.sanitize import sanitize
from athena.core.suggestion import COPY, Suggestion
from athena.core.terminal import Command

TOOL = "assist"
MAX_FILES = 3
# Few enough to read while you work. The most specific ideas are added first.
MAX_SUGGESTIONS = 3
# An idea isn't offered again until this many other ideas have been shown in that terminal.
REMEMBERED_IDEAS = 30
MAX_LISTED = 200
_GLOB = re.compile(r"[*?\[]")
_WRAPPERS = {"sudo", "doas", "time", "nice", "nohup", "command", "builtin", "exec", "env"}
# The parts whose ideas a person turned off, like CTF ideas on a machine used for other work.
OFF_SETTING = "assist_ideas_off"


@dataclass
class Session:
    """What the assistant remembers, per terminal, so it doesn't keep saying the same thing."""

    ran: dict[str, dict[Path, set[str]]] = field(default_factory=dict)
    shown: dict[str, deque[tuple[str, str]]] = field(default_factory=dict)

    def note_run(self, command: Command, program: str, files: list[Path]) -> set[str]:
        """Record what ran on these files, and return every program used on them so far."""
        by_file = self.ran.setdefault(command.shell, {})
        used: set[str] = set()
        for file in files:
            by_file.setdefault(file, set()).add(program)
            used |= by_file[file]
        return used

    def only_new(self, command: Command, ideas: list[Suggestion]) -> list[Suggestion]:
        shown = self.shown.setdefault(command.shell, deque(maxlen=REMEMBERED_IDEAS))
        fresh = [idea for idea in ideas if _idea_key(idea) not in shown]
        fresh = fresh[:MAX_SUGGESTIONS]
        shown.extend(_idea_key(idea) for idea in fresh)
        return fresh


def _idea_key(idea: Suggestion) -> tuple[str, str]:
    """Its title and first line. A script changes as you work, but it's still the same idea."""
    return idea.title, (idea.payload.splitlines() or [""])[0]


def suggest(command: Command, session: Session | None = None) -> list[Suggestion]:
    words = _words(command.text)
    if not words:
        return []
    program = Path(words[0]).name
    files = _files(command, words)
    used = session.note_run(command, program, files) if session else {program}
    found: list[Suggestion] = []
    off = ideas_off()
    for part, handler in parts.providers_by_part("assist"):
        if part not in off:
            found += handler.on_command(command, words, program, files, used)
    unique: dict[str, Suggestion] = {}
    for item in found:
        unique.setdefault(item.payload or item.title, item)
    ideas = sorted(unique.values(), key=lambda item: item.confidence == "low")
    return session.only_new(command, ideas) if session else ideas[:MAX_SUGGESTIONS]


def idea_parts() -> list[str]:
    """The installed parts that have ideas to give, whether they're on or off."""
    return [part for part, _handler in parts.providers_by_part("assist")]


def active_parts() -> list[str]:
    """The parts whose ideas are on, so one part can leave a job to another that does it."""
    off = ideas_off()
    return [part for part in idea_parts() if part not in off]


def ideas_off() -> set[str]:
    value = settings.get(OFF_SETTING, [])
    return {str(name) for name in value} if isinstance(value, list) else set()


def set_ideas(part: str, on: bool) -> None:
    """Turn one part's ideas on or off, for every assistant from now on."""
    off = ideas_off() - {part} if on else ideas_off() | {part}
    settings.set_value(OFF_SETTING, sorted(off))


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
