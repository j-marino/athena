"""Tips on your commands, learned when a terminal closes. No AI, and off unless you turn it on.

Designed against what made Clippy hated: it didn't learn, it interrupted, and it talked down to
people. So tips only cover what you really repeat, stop when you've shown you know it, never
interrupt, and say nothing at all if nothing is worth saying. That should be the usual case.

Only shapes and counts are kept, built from an allowlist: a program's name if it's installed, flags
Athena knows for it, and nothing else. A password typed as an argument can't get in, because
arguments are never kept in any form. See docs/plan.md, sections 4.10 and 4.10.7.
"""

import json
import os
import re
import shlex
import shutil
import tempfile
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

from athena.core import flag_notes, settings

FORMAT = 1
RETAIN_WEEKS = 13
MAX_SHAPES = 5000
MAX_LINE = 4096
MAX_SPOOL_BYTES = 2 * 1024 * 1024
ON_MARKER = "tips-on"
QUIET_MARKER = "tips-quiet"
PAUSE_MARKER = "tips-pause"
MAX_PAUSE = timedelta(days=30)
LEVELS = ("new", "regular", "fluent")
# How much use makes someone regular or fluent with one program. Starting guesses, like the rest.
REGULAR_USES = 20
FLUENT_USES = 100
FLUENT_FLAGS = 6
# The most skilled a person can be and still get each kind of tip. A shorter spelling is basic, so
# someone fluent with a program who still types the long one probably means to.
LEVEL_MAX = {"serious_time_save": "regular"}
MIN_ALTERNATIVE_USES = 8
NEXT_TIP = "next-tip"
# The bars for a tip. They're strict on purpose: fewer is safer than more.
MIN_MISSED_FLAG = 2
MIN_ALIAS_USES = 10
MIN_ALIAS_SAVING = 3
MIN_SYNONYM_PER_WEEK = 200
QUIET_COMMANDS = 200
QUIET_DAYS = 3
MIN_GAP_DAYS = 3
MAX_GAP_DAYS = 30
MAX_PER_WEEK = 2
MAX_TIMES_SHOWN = 2
STOP_AFTER_IGNORED = 3
IGNORED_AFTER_USES = 10
ACTED_AFTER_USES = 2
_SHORT_FLAG = re.compile(r"-[A-Za-z]")
_LONG_FLAG = re.compile(r"--[a-z][a-z-]{0,24}")
_PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,40}")
_ALIAS_NAME = re.compile(r"[A-Za-z0-9_.+-]{1,40}")
_ALIAS_LINE = re.compile(r"^(?:alias\s+)?([^=\s]+)=(.*)$")
_COMPLEX = re.compile(r"[`$<>|;&(){}]|\b(?:eval|exec)\b")
_WRAPPERS = {"sudo", "doas", "env", "nice", "nohup", "time", "command", "builtin"}
_SUBCOMMANDS = {
    "git": {
        "add",
        "branch",
        "checkout",
        "commit",
        "diff",
        "log",
        "merge",
        "pull",
        "push",
        "status",
    },
    "systemctl": {"status", "start", "stop", "restart", "enable", "disable"},
    "docker": {"ps", "run", "exec", "logs", "build", "images"},
    "dnf": {"install", "remove", "upgrade", "search", "info"},
}
# Same option, two spellings, from each tool's own documentation. Only these count, because a wrong
# shortening is worse than none. tests/domains/test_tips.py checks them against the real programs.
SYNONYMS = {
    ("grep", "--ignore-case"): "-i",
    ("grep", "--recursive"): "-r",
    ("grep", "--line-number"): "-n",
    ("grep", "--invert-match"): "-v",
    ("ls", "--all"): "-a",
    ("ls", "--human-readable"): "-h",
    ("tar", "--extract"): "-x",
    ("tar", "--verbose"): "-v",
    ("tar", "--create"): "-c",
    ("cp", "--recursive"): "-r",
    ("rm", "--recursive"): "-r",
    ("rm", "--force"): "-f",
    ("curl", "--silent"): "-s",
    ("curl", "--location"): "-L",
    ("journalctl", "--follow"): "-f",
    ("git commit", "--message"): "-m",
    ("git status", "--short"): "-s",
}
# Names a shell runs itself, even though a program of that name is often on PATH too. What you typed
# never reached that program, so nothing learned from it can be a tip about the program.
BUILTINS = frozenset(
    "alias bg builtin cd command echo false fc fg getopts hash jobs kill printf pwd read test "
    "time true type ulimit umask unalias wait [".split()
)
# An alias that only adds colour still runs the same program, with the same meaning for every other
# flag. Fedora's own `alias grep='grep --color=auto'` is the common case. Anything else is unsure.
_COLOUR = re.compile(r"--colou?r(?:=(?:auto|always|never|tty|if-tty))?")
MAX_IDENTIFY_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class Identity:
    """How to know a program is the one a tip describes, by reading its file, never by running it.

    The real file must be an executable with one of these names once links are followed, and
    contain every marker and none of the refusals. That tells GNU grep from ugrep or BusyBox
    installed as grep, which share the name but not every flag.
    """

    names: frozenset[str]
    markers: tuple[bytes, ...]
    refuse: tuple[bytes, ...] = ()


_COREUTILS = (b"GNU coreutils",)
_NOT_COREUTILS = (b"BusyBox", b"uutils")
IDENTITIES = {
    "grep": Identity(frozenset({"grep"}), (b"GNU grep",), (b"ugrep", b"BusyBox")),
    "ls": Identity(frozenset({"ls"}), _COREUTILS, _NOT_COREUTILS),
    "cp": Identity(frozenset({"cp"}), _COREUTILS, _NOT_COREUTILS),
    "rm": Identity(frozenset({"rm"}), _COREUTILS, _NOT_COREUTILS),
    "tar": Identity(frozenset({"tar"}), (b"GNU tar",), (b"bsdtar", b"libarchive", b"BusyBox")),
    "curl": Identity(frozenset({"curl"}), (b"libcurl",), (b"BusyBox",)),
    "journalctl": Identity(frozenset({"journalctl"}), (b"systemd",)),
    "git": Identity(frozenset({"git"}), (b"git version",)),
    "rg": Identity(frozenset({"rg"}), (b"ripgrep",)),
}
_ELF = b"\x7fELF"


def learn_dir() -> Path:
    return settings.data_dir() / "learn"


def store_file() -> Path:
    return learn_dir() / "store.json"


def next_tip_file() -> Path:
    return learn_dir() / NEXT_TIP


def on_marker() -> Path:
    return settings.config_dir() / ON_MARKER


def quiet_marker() -> Path:
    return settings.config_dir() / QUIET_MARKER


def pause_marker() -> Path:
    """Holds the time a pause ends, in seconds. The shell hook reads it with builtins only."""
    return settings.config_dir() / PAUSE_MARKER


def mutes_file() -> Path:
    return settings.config_dir() / "tips.json"


def spool_dir() -> Path | None:
    base = os.environ.get("XDG_RUNTIME_DIR")
    return Path(base) / "athena-tips" if base else None


def enabled() -> bool:
    return on_marker().exists()


def is_on_path(program: str) -> bool:
    return shutil.which(program) is not None


def program_is(program: str, which=shutil.which) -> bool:
    """Whether the program on PATH is the one a tip about it describes. Unsure means no.

    It reads the file and never runs it: running it would start an unknown program, and the
    `--version` text a program prints is whatever it wants to say. A copy, a wrapper script, or
    another tool linked to the name all fail.
    """
    identity = IDENTITIES.get(program)
    found = which(program) if identity else None
    if not identity or not found:
        return False
    real = os.path.realpath(found)
    if os.path.basename(real) not in identity.names:
        return False
    try:
        descriptor = os.open(real, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError:
        return False
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat_is_regular(info) or info.st_size > MAX_IDENTIFY_BYTES:
            return False
        if not info.st_mode & 0o111:
            return False
        content = source.read(MAX_IDENTIFY_BYTES)
    return (
        content.startswith(_ELF)
        and all(marker in content for marker in identity.markers)
        and not any(refused in content for refused in identity.refuse)
    )


@dataclass(frozen=True)
class Command:
    code: int
    text: str


def parse_spool(text: str) -> list[Command]:
    """Lines of an exit code, a tab and the command. Anything else is skipped."""
    commands = []
    for line in text.splitlines():
        code, separator, command = line.partition("\t")
        if separator and code.isdecimal() and command.strip() and len(command) <= MAX_LINE:
            commands.append(Command(int(code), command.strip()))
    return commands


def _alias_lines(text: str) -> list[tuple[str, str | None, bool]]:
    """Each alias as (name, what it does, or None if unreadable, whether it's fish's form).

    bash and zsh print `alias name='value'`, and zsh adds `alias -g` and `alias -s` for global and
    suffix aliases. fish prints `alias name 'value'`. Every name is returned, even odd ones, so a
    name that might not mean the program is never mistaken for it.
    """
    found = []
    for line in text.splitlines():
        line = line.strip()
        match = _ALIAS_LINE.match(line)
        if match and not match[1].startswith("-"):
            try:
                value = shlex.split(match[2])
            except ValueError:
                value = []
            found.append((match[1], value[0] if len(value) == 1 else None, False))
            continue
        try:
            words = shlex.split(line)
        except ValueError:
            words = line.split()
        if len(words) >= 2 and words[0] == "alias":
            flags = [word for word in words[1:] if word.startswith("-")]
            rest = [word for word in words[1:] if not word.startswith("-")]
            if not rest:
                continue
            name, equals, _value = rest[0].partition("=")
            fish = not flags and len(rest) == 2 and not equals
            found.append((name, rest[1] if fish else None, fish))
    return found


def parse_aliases(text: str) -> dict[str, str]:
    """A shell's aliases, as `alias` prints them. Global and odd ones are left out, to be safe."""
    found = {}
    for name, value, _fish in _alias_lines(text):
        if value and _ALIAS_NAME.fullmatch(name) and not _COMPLEX.search(value):
            found[name] = value
    return found


def parse_functions(text: str) -> frozenset[str]:
    """The names of a shell's functions: bash's `declare -F`, zsh's names, or fish's `functions -n`.

    A name with odd characters can only split into extra words here, and an extra word can only
    make a tip less likely, never more.
    """
    names = set()
    for line in text.splitlines():
        words = re.split(r"[\s,]+", line.strip())
        if words[:1] == ["declare"]:
            words = words[-1:]
        names.update(word for word in words if word)
    return frozenset(names)


def _transparent(name: str, value: str | None) -> bool:
    """An alias that runs the program of the same name, only adding colour."""
    if not value or _COMPLEX.search(value):
        return False
    words = value.split()
    return words[0] == name and all(_COLOUR.fullmatch(word) for word in words[1:])


@dataclass(frozen=True)
class Shell:
    """What a terminal's names meant when it closed. Read in memory, and never kept.

    `shadowed` holds names that, typed in that terminal, didn't simply run the program of that
    name: aliases (other than colour ones), functions, and fish's own wrappers. `replaced` holds
    aliases that a function of the same name makes unsure, in bash and zsh.
    """

    aliases: dict[str, str]
    shadowed: frozenset[str]
    replaced: frozenset[str]


def parse_shell(alias_text: str, function_text: str) -> Shell:
    lines = _alias_lines(alias_text)
    functions = parse_functions(function_text)
    transparent = {name for name, value, _fish in lines if _transparent(name, value)}
    fish = {name for name, _value, is_fish in lines if is_fish}
    alias_names = {name for name, _value, _fish in lines}
    # fish makes every alias a function, so only its other functions say anything about an alias.
    # bash and zsh look up functions after expanding an alias, so a function always wins there.
    shadowed = (alias_names - transparent) | (functions - (transparent & fish))
    replaced = (alias_names - fish) & functions
    return Shell(parse_aliases(alias_text), frozenset(shadowed), frozenset(replaced))


def _words(text: str) -> list[str] | None:
    """A command's words, or None if it's too complicated to reason about safely."""
    if _COMPLEX.search(text):
        return None
    try:
        words = shlex.split(text)
    except ValueError:
        return None
    if not words or "=" in words[0]:
        return None
    return words


def _real_words(words: list[str]) -> tuple[list[str], bool]:
    wrapped = False
    while words and words[0] in _WRAPPERS:
        words, wrapped = words[1:], True
    return words, wrapped


def _known_flags(program: str, subcommand: str, table: dict) -> dict:
    flags = dict(table.get(program, {}).get("flags", {}))
    flags.update(table.get(f"{program} {subcommand}", {}).get("flags", {}))
    return flags


def _name_of(program: str, installed=is_on_path) -> str:
    return program if _PROGRAM.fullmatch(program) and installed(program) else ""


def shape_of(text: str, installed=is_on_path) -> str:
    """A command with everything that could identify anything removed.

    Built up from what's allowed, instead of filtering what isn't. Only a program that's installed,
    a listed subcommand and flags Athena knows for it survive. Everything else is a fixed word.
    """
    words = _words(text)
    if words is None:
        return "<complex>"
    words, _wrapped = _real_words(words)
    if not words:
        return "<complex>"
    program = _name_of(words[0], installed)
    if not program:
        return "<unknown>"
    parts = [program]
    subcommand = ""
    rest = words[1:]
    if rest and rest[0] in _SUBCOMMANDS.get(program, ()):
        subcommand = rest[0]
        parts.append(subcommand)
        rest = rest[1:]
    known = _known_flags(program, subcommand, flag_notes._table())
    curated = {
        spelling
        for (name, long_form), short in SYNONYMS.items()
        if name in (program, f"{program} {subcommand}")
        for spelling in (long_form, short)
    }
    for word in rest:
        if word.startswith("-") and word != "-":
            name = word.split("=", 1)[0]
            parts.append(name if name in known or name in curated else "<flag>")
        else:
            parts.append("<arg>")
    return " ".join(parts)


def week_of(day: date) -> str:
    year, week, _weekday = day.isocalendar()
    return f"{year}-W{week:02d}"


def _week_start(name: str) -> date | None:
    try:
        return datetime.strptime(f"{name}-1", "%G-W%V-%u").date()
    except ValueError:
        return None


COUNTED = (
    "shapes",
    "missed_flag",
    "missed_alias",
    "saved_alias",
    "used_alias",
    "synonym",
    "used_short",
    "shadowed",
    "unsure_alias",
)


def new_store() -> dict:
    return {
        "format": FORMAT,
        "commands": 0,
        "first_day": "",
        "shapes": {},
        "missed_flag": {},
        "missed_alias": {},
        "saved_alias": {},
        "used_alias": {},
        "synonym": {},
        "used_short": {},
        "shadowed": {},
        "unsure_alias": {},
        "tips": {},
        "ignored_in_a_row": 0,
        "last_shown": "",
    }


def _count(table: dict, key: str, week: str, amount: int = 1) -> None:
    weeks = table.setdefault(key, {})
    weeks[week] = weeks.get(week, 0) + amount


def _total(weeks: dict, since: str = "") -> int:
    return sum(count for week, count in weeks.items() if week >= since)


def ingest(
    store: dict,
    commands: list[Command],
    shell: Shell | None,
    day: date,
    ignored: frozenset[str] = frozenset(),
    installed=is_on_path,
) -> dict:
    """Learn from one closed terminal. The commands themselves go no further than this function.

    `shell` says what that terminal's names meant. Without it, as when a terminal was killed, only
    shapes are counted: nothing that could become a tip is learned from commands whose meaning
    isn't known.
    """
    week = week_of(day)
    store["first_day"] = store.get("first_day") or day.isoformat()
    if shell is not None:
        _note_unsure(store, shell, week, installed)
    previous: list[str] | None = None
    previous_failed = False
    for command in commands:
        words = _words(command.text)
        real = _real_words(words)[0] if words else []
        program = real[0] if real else ""
        if program in ignored:
            previous, previous_failed = None, False
            continue
        store["commands"] = store.get("commands", 0) + 1
        shape = shape_of(command.text, installed)
        if shape not in ("<complex>", "<unknown>"):
            _count(store["shapes"], shape, week)
        if shell is None:
            continue
        # A word that wasn't the program, in that terminal, says nothing about the program.
        plain = bool(program) and program not in shell.shadowed and program not in BUILTINS
        if words and command.code == 0:
            _note_alias(store, words, shell, week)
            if plain:
                _note_synonyms(store, real, week, installed)
        if plain and previous and previous_failed and command.code == 0:
            added = _added_flag(previous, real)
            if added and _name_of(program, installed):
                _count(store["missed_flag"], f"{program} {added}", week)
        previous, previous_failed = (real or None), command.code != 0
    return prune(store, day)


def _note_unsure(store: dict, shell: Shell, week: str, installed) -> None:
    """Remember which names didn't mean what a tip would say, so those tips are refused for a while.

    Only names Athena would already keep are recorded: installed programs, and aliases it has
    already counted. Your other function and alias names never reach the store.
    """
    for name in shell.shadowed:
        if _name_of(name, installed):
            _count(store["shadowed"], name, week)
    for name in store.get("missed_alias", {}):
        if name in shell.replaced or name not in shell.aliases:
            _count(store["unsure_alias"], name, week)


def _added_flag(before: list[str], after: list[str]) -> str:
    """The one flag that turned a failure into a success, with everything else the same."""
    if len(after) != len(before) + 1 or before[0] != after[0]:
        return ""
    for index, word in enumerate(after):
        if word != (before[index] if index < len(before) else None):
            same = after[:index] + after[index + 1 :] == before
            if same and (_SHORT_FLAG.fullmatch(word) or _LONG_FLAG.fullmatch(word)):
                return word
            return ""
    return ""


def _note_alias(store: dict, words: list[str], shell: Shell, week: str) -> None:
    """Compared in memory with what you typed. Only the alias's name and a count are kept."""
    aliases = shell.aliases
    if words[0] in aliases:
        _count(store["used_alias"], words[0], week)
        return
    for name, expansion in aliases.items():
        if name in shell.replaced:
            continue
        target = shlex.split(expansion)
        if len(target) >= 1 and words[: len(target)] == target and len(expansion) > len(name):
            _count(store["missed_alias"], name, week)
            _count(store["saved_alias"], name, week, len(expansion) - len(name))
            return


def _note_synonyms(store: dict, real: list[str], week: str, installed) -> None:
    if not real or not _name_of(real[0], installed):
        return
    program = real[0]
    subcommand = real[1] if len(real) > 1 and real[1] in _SUBCOMMANDS.get(program, ()) else ""
    for word in real[1:]:
        for name in (program, f"{program} {subcommand}"):
            short = SYNONYMS.get((name, word))
            if short:
                key = f"{name} {word}"
                _count(store["synonym"], key, week, len(word) - len(short))
            elif word.startswith("-") and (name, word) not in SYNONYMS:
                for (known_name, _long), known_short in SYNONYMS.items():
                    if known_name == name and known_short == word:
                        _count(store["used_short"], f"{name} {word}", week)


def prune(store: dict, day: date) -> dict:
    """Forget anything older than the retention period, and the least used beyond the limit."""
    cutoff = day - timedelta(weeks=RETAIN_WEEKS)
    for name in COUNTED:
        table = store[name]
        for key in list(table):
            table[key] = {
                week: count
                for week, count in table[key].items()
                if (start := _week_start(week)) is not None and start >= cutoff
            }
            if not table[key]:
                del table[key]
    shapes = store["shapes"]
    if len(shapes) > MAX_SHAPES:
        kept = sorted(shapes, key=lambda key: (-_total(shapes[key]), key))[:MAX_SHAPES]
        store["shapes"] = {key: shapes[key] for key in kept}
    return store


@dataclass(frozen=True)
class Tip:
    id: str
    kind: str  # missed_flag, missed_command or serious_time_save
    line: str  # One line, for above a prompt.
    why: str
    level: int  # How much the saving is worth, so the best comes first.
    source: tuple[str, str] = ("", "")  # Which count it came from, to see if it keeps happening.
    name: str = ""  # The program or alias the tip is about, checked again before it's shown.


def _tip_id(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode()).hexdigest()[:4]


def find_tips(store: dict, identify=None, level: str = "") -> list[Tip]:
    """What's worth saying, best first. Usually nothing.

    It reads the store, and `identify` reads a program's file for a tip that depends on which
    program it is. Any doubt about what a name means drops the tip (see `refused`), and so does a
    tip below your skill with that program. `level` is the one you set, if you set one.
    """
    kept = [
        tip
        for tip in candidate_tips(store)
        if not refused(store, tip, identify) and suits(store, tip, level)
    ]
    return sorted(kept, key=lambda tip: (-tip.level, tip.id))


def candidate_tips(store: dict) -> list[Tip]:
    """Every tip the counts would support, before checking it's right for you. Never shown as is."""
    found = []
    for key, weeks in store.get("missed_flag", {}).items():
        count = _total(weeks)
        program, _, flag = key.partition(" ")
        short_used = store["used_short"].get(f"{program} {flag}")
        if count >= MIN_MISSED_FLAG and not short_used:
            found.append(
                Tip(
                    _tip_id(f"flag {key}"),
                    "missed_flag",
                    f"{program} failed, then worked with {flag}, {count} times lately. "
                    f"You could start with {flag}.",
                    f"Each time, the same {program} command failed, and adding {flag} fixed it.",
                    count * 20,
                    ("missed_flag", key),
                    program,
                )
            )
    for name, weeks in store.get("missed_alias", {}).items():
        count = _total(weeks)
        saved = _total(store["saved_alias"].get(name, {}))
        if count >= MIN_ALIAS_USES and saved / max(count, 1) >= MIN_ALIAS_SAVING:
            found.append(
                Tip(
                    _tip_id(f"alias {name}"),
                    "missed_command",
                    f"Your alias {name} does what you typed out {count} times lately.",
                    "It would have saved you typing, since it's exactly what you typed.",
                    saved,
                    ("missed_alias", name),
                    name,
                )
            )
    for key, weeks in store.get("synonym", {}).items():
        per_week = max(weeks.values(), default=0)
        name, _, word = key.rpartition(" ")
        short = SYNONYMS.get((name, word))
        if (
            short
            and per_week >= MIN_SYNONYM_PER_WEEK
            and not store["used_short"].get(f"{name} {short}")
        ):
            found.append(
                Tip(
                    _tip_id(f"synonym {key}"),
                    "serious_time_save",
                    f"{name} {short} is the same as {name} {word}. "
                    f"It would save about {per_week} characters a week.",
                    "Both spellings are in that program's own documentation.",
                    per_week,
                    ("synonym", key),
                    name.split()[0],
                )
            )
    return found


def refused(store: dict, tip: Tip, identify=None) -> bool:
    """Whether a tip could be wrong for you, so it mustn't be shown.

    A name that recently was an alias, a function or a builtin in one of your terminals may not run
    the program the tip is about. An alias that went missing, or that a function of the same name
    hides, may not do what you typed. A shorter spelling is only the same option in the program
    whose manual says so, so that program must be the one on your PATH.
    """
    if tip.kind == "missed_command":
        return not tip.name or bool(store.get("unsure_alias", {}).get(tip.name))
    if not tip.name or tip.name in BUILTINS or store.get("shadowed", {}).get(tip.name):
        return True
    identify = identify or program_is
    return tip.kind == "serious_time_save" and not identify(tip.name)


def skill(store: dict, program: str) -> str:
    """How well you know one program, from how often you use it and how many of its flags.

    Per program, so being fluent with git says nothing about awk. Only known flags count, since
    unknown ones are stored as <flag>.
    """
    uses = 0
    flags = set()
    for shape, weeks in store.get("shapes", {}).items():
        words = shape.split()
        if words[0] == program:
            uses += _total(weeks)
            flags.update(word for word in words[1:] if word.startswith("-"))
    if uses >= FLUENT_USES and len(flags) >= FLUENT_FLAGS:
        return "fluent"
    return "regular" if uses >= REGULAR_USES else "new"


def suits(store: dict, tip: Tip, level: str = "") -> bool:
    """Whether a tip is at your level with its program. A level you set wins over the guess."""
    highest = LEVEL_MAX.get(tip.kind)
    if highest is None:
        return True
    yours = level if level in LEVELS else skill(store, tip.name)
    return LEVELS.index(yours) <= LEVELS.index(highest)


@dataclass(frozen=True)
class Alternative:
    """A different tool for a job you do often. Never a tip, never passive, and never "the same"."""

    id: str
    line: str
    why: str


# Each says plainly that it's a different tool that behaves differently. Only shown if installed,
# known by reading its file, and not an alias or function in your shell.
ALTERNATIVES = {
    "rg": (
        "grep",
        ("-r", "--recursive"),
        "rg (ripgrep) is a different tool that also searches folders, often faster.",
        "It behaves differently from grep -r: by default it skips hidden files, binary files and "
        "anything listed in .gitignore, and its flags aren't all the same. See man rg.",
    ),
}


def find_alternatives(store: dict, identify=None) -> list[Alternative]:
    """Other tools worth knowing about, for `athena tips --alternatives` only."""
    identify = identify or program_is
    found = []
    for tool, (program, flags, line, why) in ALTERNATIVES.items():
        uses = sum(
            _total(weeks)
            for shape, weeks in store.get("shapes", {}).items()
            if shape.split()[0] == program and set(shape.split()) & set(flags)
        )
        if (
            uses >= MIN_ALTERNATIVE_USES
            and not store.get("shadowed", {}).get(tool)
            and identify(tool)
        ):
            found.append(Alternative(_tip_id(f"alternative {tool}"), line, why))
    return found


def paused(now: float | None = None) -> bool:
    """Whether recording is paused. An unreadable or past pause is removed, and isn't a pause."""
    now = time.time() if now is None else now
    try:
        until = int(pause_marker().read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pause_marker().unlink(missing_ok=True)
        return False
    if until <= now:
        pause_marker().unlink(missing_ok=True)
        return False
    return True


def pause(length: timedelta, now: float | None = None) -> float:
    """Stop recording for a while. Returns when it ends, in seconds."""
    now = time.time() if now is None else now
    until = now + min(length, MAX_PAUSE).total_seconds()
    _write_private(pause_marker(), f"{int(until)}\n")
    return until


def parse_length(text: str) -> timedelta | None:
    """30m, 2h or 3d. Anything else is None."""
    match = re.fullmatch(r"([1-9][0-9]{0,3})([mhd])", text.strip().lower())
    if not match:
        return None
    unit = {"m": "minutes", "h": "hours", "d": "days"}[match[2]]
    return timedelta(**{unit: int(match[1])})


def mark_wrong(tip_id: str, store: dict, day: date) -> Tip | None:
    """Mute a tip you say is wrong, and keep its line here so you can report it. Never sent."""
    tip = next((tip for tip in candidate_tips(store) if tip.id == tip_id), None)
    mutes = load_mutes()
    mutes["tips"] = sorted({*mutes.get("tips", []), tip_id})
    wrong = [entry for entry in mutes.get("wrong", []) if entry.get("id") != tip_id]
    wrong.append({"id": tip_id, "line": tip.line if tip else "", "day": day.isoformat()})
    mutes["wrong"] = wrong
    save_mutes(mutes)
    next_tip_file().unlink(missing_ok=True)
    return tip


def _state(store: dict, tip: Tip) -> dict:
    return store["tips"].setdefault(tip.id, {"shown": 0, "last_shown": "", "outcome": ""})


def choose_passive(store: dict, tips: list[Tip], day: date, muted: frozenset[str]) -> Tip | None:
    """The one tip to show above a prompt, if any, once every limit agrees."""
    if store.get("commands", 0) < QUIET_COMMANDS:
        return None
    first = store.get("first_day")
    if not first or (day - date.fromisoformat(first)).days < QUIET_DAYS:
        return None
    if store.get("ignored_in_a_row", 0) >= STOP_AFTER_IGNORED:
        return None
    last = store.get("last_shown")
    if last:
        gap = min(MIN_GAP_DAYS * 2 ** store.get("ignored_in_a_row", 0), MAX_GAP_DAYS)
        if (day - date.fromisoformat(last)).days < gap:
            return None
    shown_this_week = sum(
        1
        for state in store["tips"].values()
        if state.get("last_shown")
        and week_of(date.fromisoformat(state["last_shown"])) == week_of(day)
    )
    if shown_this_week >= MAX_PER_WEEK:
        return None
    for tip in tips:
        state = store["tips"].get(tip.id, {})
        if tip.id in muted or state.get("outcome") or state.get("shown", 0) >= MAX_TIMES_SHOWN:
            continue
        return tip
    return None


def settle_outcomes(store: dict, tips: list[Tip]) -> None:
    """Learn from what you did after a tip. If it stops applying, it worked. If not, back off."""
    current = {tip.id: tip for tip in tips}
    for tip_id, state in store["tips"].items():
        if state.get("outcome") or not state.get("shown"):
            continue
        tip = current.get(tip_id)
        if tip is None:
            state["outcome"] = "acted"
            store["ignored_in_a_row"] = 0
            continue
        table, key = tip.source
        since = week_of(date.fromisoformat(state["last_shown"]))
        later = _total(store.get(table, {}).get(key, {}), since)
        if later - state.get("count_when_shown", 0) >= IGNORED_AFTER_USES:
            state["outcome"] = "ignored"
            store["ignored_in_a_row"] = store.get("ignored_in_a_row", 0) + 1


def line_for(tip: Tip) -> str:
    return f"athena: {tip.line}  (athena tips mute {tip.id})"[:200]


def load_store() -> dict:
    try:
        data = json.loads(store_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return new_store()
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        return new_store()
    return {**new_store(), **data}


def _write_private(file: Path, text: str) -> None:
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temporary = tempfile.mkstemp(dir=file.parent, prefix=f".{file.name}.")
    with os.fdopen(handle, "w", encoding="utf-8") as output:
        output.write(text)
    os.chmod(temporary, 0o600)
    os.replace(temporary, file)


def save_store(store: dict) -> None:
    _write_private(store_file(), json.dumps(store, indent=1, sort_keys=True))


def load_mutes() -> dict:
    try:
        data = json.loads(mutes_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"tips": [], "programs": []}
    return data if isinstance(data, dict) else {"tips": [], "programs": []}


def save_mutes(mutes: dict) -> None:
    _write_private(mutes_file(), json.dumps(mutes, indent=1, sort_keys=True))


def _read_private_file(file: Path, limit: int = MAX_SPOOL_BYTES) -> str:
    """Only a regular file you own, without following a link."""
    descriptor = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if info.st_uid != os.getuid() or not stat_is_regular(info):
            raise OSError(f"{file.name} isn't a private file")
        return source.read(limit).decode("utf-8", "replace")


def stat_is_regular(info: os.stat_result) -> bool:
    import stat

    return stat.S_ISREG(info.st_mode)


def _shell_gone(pid_text: str) -> bool:
    if not pid_text.isdecimal():
        return True
    try:
        os.kill(int(pid_text), 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


def _read_shell(alias_file: Path, function_file: Path) -> Shell | None:
    """What that terminal's names meant, or None if it can't be known.

    Both files are written as the shell exits. A shell that was killed, or a hook from before this
    check, leaves no function list, and then nothing it ran can count towards a tip.
    """
    try:
        functions = _read_private_file(function_file)
        aliases = _read_private_file(alias_file) if alias_file.exists() else ""
    except OSError:
        return None
    return parse_shell(aliases, functions)


def session_end(pid: str, day: date | None = None) -> int:
    """A terminal has closed: learn from it, and from any that died without saying so.

    Then the raw commands are deleted. It reads only this person's spool folder, so nothing can
    point it anywhere else, and it does nothing at all if tips are off.
    """
    folder = spool_dir()
    if folder is None or not folder.is_dir():
        return 0
    spools = []
    for file in folder.glob("session-*"):
        owner = file.name.removeprefix("session-")
        if owner == pid or _shell_gone(owner):
            spools.append(file)
    if not enabled():
        for file in [*spools, *folder.glob("aliases-*"), *folder.glob("functions-*")]:
            file.unlink(missing_ok=True)
        return 0
    day = day or date.today()
    store = load_store()
    mutes = load_mutes()
    ignored = frozenset(mutes.get("programs", []))
    handled = 0
    for file in spools:
        owner = file.name.removeprefix("session-")
        alias_file = folder / f"aliases-{owner}"
        function_file = folder / f"functions-{owner}"
        try:
            text = _read_private_file(file)
        except OSError:
            text = ""
        ingest(store, parse_spool(text), _read_shell(alias_file, function_file), day, ignored)
        for used in (file, alias_file, function_file):
            used.unlink(missing_ok=True)
        handled += 1
    settle_outcomes(store, candidate_tips(store))
    paused()  # Removes a pause that has ended, since fish has no clock to tell.
    if not quiet_marker().exists():
        tips = find_tips(store, level=mutes.get("level", ""))
        chosen = choose_passive(store, tips, day, frozenset(mutes.get("tips", [])))
        if chosen and not next_tip_file().exists():
            _write_private(next_tip_file(), line_for(chosen) + "\n")
            state = _state(store, chosen)
            state["shown"] += 1
            state["last_shown"] = day.isoformat()
            table, key = chosen.source
            state["count_when_shown"] = _total(store.get(table, {}).get(key, {}), week_of(day))
            store["last_shown"] = day.isoformat()
    save_store(store)
    return handled


def forget_all() -> None:
    store_file().unlink(missing_ok=True)
    next_tip_file().unlink(missing_ok=True)


def forget_program(program: str) -> int:
    store = load_store()
    removed = 0
    for name in ("shapes", "missed_flag", "synonym", "used_short", "shadowed"):
        for key in list(store[name]):
            if key == program or key.startswith(f"{program} "):
                del store[name][key]
                removed += 1
    save_store(store)
    return removed


def forget_shape(shape: str) -> bool:
    store = load_store()
    found = store["shapes"].pop(shape, None) is not None
    save_store(store)
    return found
