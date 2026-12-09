"""Recipes: small bash scripts, grouped into sections, that Athena runs on challenge files.

Athena's own recipes are in `athena/recipes/<section>/`. Yours go in
`~/.config/athena/recipes/<section>/`, and a recipe of yours with the same name replaces Athena's.
A file called `<name>.disabled` there turns a recipe off. A new folder there becomes a new section
in the TUI.

A recipe is ordinary bash, with `{file}` where the challenge file goes. Comment lines starting
`# athena:` at the top describe it:

    # athena: title = Look for embedded files
    # athena: about = binwalk lists files hidden inside this one.
    # athena: when = image archive binary
    # athena: needs = binwalk
    # athena: timeout = 60
    # athena: clue = (?i)zip archive => Hidden zip archive
    # athena: show = always
    # athena: replaces = flags
    stegseek {file} {wordlist:passwords}

`{wordlist:passwords}` is the chosen list of that kind (supplied by the CTF part). A recipe whose
wordlist isn't installed is skipped, with a tip saying how to get one.

`replaces` names checks of Athena's own that the recipe does instead, faster, when it can run.
Athena does them itself again when the recipe is off, missing a program, or can't be sandboxed.
The only one so far is `flags`: the flag search through large files.

`show = clues` keeps a recipe's output in the history only, and adds just its flags and clues to
the findings. That suits noisy recipes like strings.
    binwalk {file}

Recipes always run in the sandbox in `athena.core.sandbox`. They can never run the challenge file
itself: a recipe that tries is refused.
"""

import re
import shlex
import shutil
from dataclasses import dataclass, field, replace
from pathlib import Path

from athena.core import filetypes, parts, sandbox, settings
from athena.core.sanitize import sanitize

BUILTIN_DIR = Path(__file__).resolve().parent.parent / "recipes"


def part_recipe_dirs() -> list[Path]:
    """The recipe folders of installed parts."""
    found = (part.root / "recipes" for part in parts.installed().parts)
    return [folder for folder in found if folder.is_dir()]


SUFFIX = ".sh"
DISABLED_SUFFIX = ".disabled"
MAX_RECIPE_BYTES = 64 * 1024
SHOW_CHOICES = ("always", "clues")
_SECTION_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_RECIPE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_HEADER = re.compile(r"#\s*athena:\s*([a-z-]+)\s*=\s*(.*)")
_PLACEHOLDER = "{file}"
# Words from the challenge (its name, metadata and README), to try as passwords.
_CONTEXT = "{context}"
_BLOCKS = re.compile(r"(?m)^\s*(if|for|while|until|case)\b|^\s*\w+\s*\(\)\s*\{")
# Defence in depth: the sandbox already contains anything that runs, but a recipe should never
# try to run the challenge file. This catches it as a command, or handed to an interpreter.
# Programs that run a file handed to them, possibly after some options.
_INTERPRETERS = (
    r"exec|source|\.|bash|sh|zsh|dash|ksh|fish|python[0-9.]*|perl|ruby|node|php|lua|tclsh|"
    r"wine|mono|java|qemu-[\w-]+|ld\.so|ld-linux[\w.-]*|gdb|strace|ltrace"
)
# Programs that run a command given anywhere in their arguments, or make a file runnable.
_WRAPPERS = r"env|nohup|timeout|setsid|nice|ionice|xargs|chmod|cp|mv|ln|install|stdbuf|taskset"
_RUNS_FILE = re.compile(
    r"""(?:^|[;&|(`{!]|\$\(|\bthen\b|\bdo\b|\belse\b)\s*"""
    rf"""(?:(?:\S*/)?(?:(?:{_INTERPRETERS})\s+(?:-\S+\s+)*|(?:{_WRAPPERS})\s+(?:\S+\s+)*))?"""
    r"""["']?(?:\S*/)?\{file\}"""
)


_WORDLIST = re.compile(r"\{wordlist:([a-z0-9_-]+)\}")


def _fill(body: str, inside_sandbox: bool) -> tuple[str, list[str]]:
    """Put in the wordlists. Without the part that has them, those recipes can't run."""
    provider = parts.provider("recipe_text")
    if provider:
        return provider.fill(body, inside_sandbox)
    return body, sorted(set(_WORDLIST.findall(body)))


class RecipeError(Exception):
    """A recipe file can't be used."""


@dataclass(frozen=True)
class Recipe:
    name: str
    section: str
    path: Path
    body: str
    title: str
    about: str = ""
    when: frozenset[str] = frozenset()
    needs: tuple[str, ...] = ()
    timeout: int = sandbox.DEFAULT_TIMEOUT
    clues: tuple[tuple[re.Pattern[str], str], ...] = ()
    show: str = "always"
    category: str = ""  # Like pwn or rev, for the overview's guess. The section if not set.
    # Athena's own checks this recipe does instead, like "flags". See recipe_scan.delegated.
    replaces: frozenset[str] = frozenset()
    builtin: bool = True
    replaces_builtin: bool = False
    # Set on your copy of one of Athena's recipes when an update has changed Athena's since.
    builtin_changed: bool = False
    based_on: str = ""
    enabled: bool = True

    @property
    def origin(self) -> str:
        if not self.builtin:
            if self.builtin_changed:
                return "yours, and Athena's has changed since you copied it"
            return "yours, replacing Athena's" if self.replaces_builtin else "yours"
        return "Athena's"

    def applies_to(self, kinds: set[str]) -> bool:
        return not self.when or bool(self.when & kinds)

    def missing_programs(self) -> list[str]:
        return [program for program in self.needs if shutil.which(program) is None]

    def missing_wordlists(self) -> list[str]:
        """Kinds of wordlist the recipe uses, like passwords, that none is installed for."""
        return _fill(self.body, True)[1]

    @property
    def keeps_files(self) -> bool:
        """Whether it writes files to keep, like a spectrogram, to /work/out."""
        return f"{sandbox.WORK_DIR}/out" in self.body

    @property
    def uses_context(self) -> bool:
        return _CONTEXT in self.body

    def script_for(self, file: Path) -> str:
        """The script to run in the sandbox, where the file has a fixed, safe name."""
        body = _fill(self.body, True)[0]
        body = body.replace(_CONTEXT, f"{sandbox.CONTEXT_DIR}/words.txt")
        return body.replace(_PLACEHOLDER, shlex.quote(sandbox.inside_path(file)))

    def script_for_you(self, file: Path) -> str:
        """The recipe as a script to run yourself, outside the sandbox, kept as it's written.

        The sandbox's scratch folder, /work, becomes athena-work in the current folder.
        """
        body = _fill(self.body, False)[0]
        body = body.replace(_PLACEHOLDER, shlex.quote(str(file)))
        if self.uses_context:
            provider = parts.provider("recipe_text")
            words = "\n".join(provider.words_for(file)[:60]) if provider else ""
            body = (
                f"# Words from the challenge to try:\ncat > athena-work/words.txt <<'WORDS'\n"
                f"{words}\nWORDS\n" + body.replace(_CONTEXT, "athena-work/words.txt")
            )
        if f"{sandbox.WORK_DIR}/" in body:
            body = body.replace(f"{sandbox.WORK_DIR}/", "athena-work/")
        if "athena-work/" in body:
            body = "mkdir -p athena-work\n" + body
        return body

    def commands_for(self, file: Path) -> tuple[str, ...]:
        """The recipe's commands for this file, to show or copy."""
        quoted = shlex.quote(str(file))
        body = _fill(self.body, False)[0].replace(_CONTEXT, "words.txt")
        joined = re.search(r"\\\n", body) or any(line.count("'") % 2 for line in body.splitlines())
        if joined or _BLOCKS.search(body) or self.uses_context or f"{sandbox.WORK_DIR}/" in body:
            # Loops and ifs only make sense together, and the sandbox's folders don't exist
            # outside it, so this is the whole script, ready to run in your own terminal.
            script = self.script_for_you(file)
            return ("\n".join(line for line in script.splitlines() if line.strip()),)
        lines = (line.strip() for line in body.splitlines())
        commands = (line for line in lines if line and not line.startswith("#"))
        return tuple(line.replace(_PLACEHOLDER, quoted) for line in commands)


@dataclass
class Section:
    name: str
    recipes: list[Recipe] = field(default_factory=list)
    # Maps a recipe file's name to why it can't be used.
    problems: dict[str, str] = field(default_factory=dict)

    @property
    def title(self) -> str:
        return section_title(self.name)

    def enabled(self) -> list[Recipe]:
        return [recipe for recipe in self.recipes if recipe.enabled]

    def get(self, name: str) -> Recipe | None:
        return next((recipe for recipe in self.recipes if recipe.name == name), None)


def user_dir() -> Path:
    return settings.config_dir() / "recipes"


def valid_section_name(name: str) -> bool:
    return bool(_SECTION_NAME.fullmatch(name))


def valid_recipe_name(name: str) -> bool:
    return bool(_RECIPE_NAME.fullmatch(name))


def section_title(name: str) -> str:
    """A section's name for people. A folder can give its own in title.txt, like "USB image" for
    usb, since a name made from the folder can read badly. The text is short, plain and checked."""
    for root in (BUILTIN_DIR, *part_recipe_dirs(), user_dir()):
        try:
            given = (root / name / "title.txt").read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            continue
        given = sanitize(given.splitlines()[0]) if given else ""
        if given and len(given) <= 24:
            return given
    return name.replace("-", " ").replace("_", " ").title()


def section_names(builtin_dir: Path | None = None, user: Path | None = None) -> list[str]:
    names: set[str] = set()
    builtin = [builtin_dir] if builtin_dir else [BUILTIN_DIR, *part_recipe_dirs()]
    for root in (*builtin, user or user_dir()):
        try:
            names |= {
                entry.name
                for entry in root.iterdir()
                if entry.is_dir() and _SECTION_NAME.fullmatch(entry.name)
            }
        except OSError:
            continue
    return sorted(names)


def load_section(name: str, builtin_dir: Path | None = None, user: Path | None = None) -> Section:
    section = Section(name)
    if not _SECTION_NAME.fullmatch(name):
        return section
    builtin_dirs = [builtin_dir] if builtin_dir else [BUILTIN_DIR, *part_recipe_dirs()]
    user_folder = (user or user_dir()) / name
    found: dict[str, Recipe] = {}
    folders = [*((folder / name, True) for folder in builtin_dirs), (user_folder, False)]
    for folder, builtin in folders:
        for file in _recipe_files(folder):
            try:
                recipe = parse(file.read_text(encoding="utf-8"), file, name, builtin)
            except (OSError, UnicodeError, RecipeError) as exc:
                section.problems[str(file)] = str(exc)
                continue
            if not builtin and recipe.name in found:
                original = found[recipe.name]
                changed = bool(recipe.based_on) and recipe.based_on != fingerprint(original.path)
                recipe = replace(recipe, replaces_builtin=True, builtin_changed=changed)
            found[recipe.name] = recipe
    disabled = {file.stem for file in _files(user_folder, DISABLED_SUFFIX)}
    section.recipes = [
        replace(recipe, enabled=recipe.name not in disabled)
        for recipe in sorted(found.values(), key=lambda item: item.title.casefold())
    ]
    return section


def parse(text: str, path: Path, section: str, builtin: bool = True) -> Recipe:
    if len(text.encode()) > MAX_RECIPE_BYTES:
        raise RecipeError("The recipe is too large.")
    values: dict[str, list[str]] = {}
    for line in text.splitlines():
        match = _HEADER.fullmatch(line.strip())
        if match:
            values.setdefault(match[1], []).append(match[2].strip())
    body = "\n".join(
        line for line in text.splitlines() if not _HEADER.fullmatch(line.strip())
    ).strip()
    commands = [line for line in body.splitlines() if line.strip() and not _comment(line)]
    if not commands:
        raise RecipeError("The recipe has no commands.")
    for line in commands:
        if _RUNS_FILE.search(line.strip()):
            raise RecipeError(
                f"It would run the challenge file ({line.strip()}), which Athena never does."
            )
    when = frozenset(word.casefold() for value in values.get("when", []) for word in value.split())
    unknown = sorted(
        word for word in when if not word.startswith(".") and word not in filetypes.KNOWN
    )
    if unknown:
        raise RecipeError(f"Unknown file kinds in 'when': {', '.join(unknown)}.")
    return Recipe(
        name=path.stem,
        section=section,
        path=path,
        body=body,
        title=(values.get("title") or [path.stem])[-1] or path.stem,
        about=" ".join(values.get("about", [])),
        when=when,
        needs=tuple(word for value in values.get("needs", []) for word in value.split()),
        timeout=_timeout(values.get("timeout")),
        clues=tuple(_clue(value) for value in values.get("clue", [])),
        show=_show(values.get("show")),
        category=(values.get("category") or [""])[-1].casefold(),
        based_on=(values.get("based-on") or [""])[-1],
        replaces=frozenset(word for value in values.get("replaces", []) for word in value.split()),
        builtin=builtin,
    )


def fingerprint(path: Path) -> str:
    """A short hash of a recipe file, to notice when an update changes Athena's version."""
    import hashlib

    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        return ""


def copy_for_editing(recipe: Recipe) -> Path:
    """Copy one of Athena's recipes to your folder, noting which version it came from.

    Updates to Athena never touch your copy. If one changes Athena's version, Athena tells you.
    """
    target = user_dir() / recipe.section / recipe.path.name
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        text = recipe.path.read_text(encoding="utf-8")
        target.write_text(f"# athena: based-on = {fingerprint(recipe.path)}\n{text}")
    return target


def new_recipe_text(title: str) -> str:
    return (
        f"# athena: title = {title}\n"
        "# athena: about = What this looks for, and what to do with the result.\n"
        "# athena: when = any\n"
        "# athena: needs = strings\n"
        "# athena: timeout = 30\n"
        "#\n"
        "# Plain bash. {file} is the challenge file, read-only. Recipes run in a sandbox with no\n"
        "# network and no access to your files, and they must never run {file} itself.\n"
        "# Output is checked for flags. 'clue = regex => title' lines turn matching output\n"
        "# lines into clues.\n"
        "strings -n 8 {file} | head -n 50\n"
    )


def _recipe_files(folder: Path) -> list[Path]:
    return [
        file
        for file in _files(folder, SUFFIX)
        if _RECIPE_NAME.fullmatch(file.stem) and file.is_file() and not file.is_symlink()
    ]


def _files(folder: Path, suffix: str) -> list[Path]:
    try:
        return sorted(file for file in folder.iterdir() if file.name.endswith(suffix))
    except OSError:
        return []


def _comment(line: str) -> bool:
    return line.lstrip().startswith("#")


def _timeout(values: list[str] | None) -> int:
    if not values:
        return sandbox.DEFAULT_TIMEOUT
    try:
        return max(1, min(int(values[-1]), sandbox.MAX_TIMEOUT))
    except ValueError as exc:
        raise RecipeError(f"The timeout must be a number of seconds, not {values[-1]!r}.") from exc


def _show(values: list[str] | None) -> str:
    value = (values or ["always"])[-1].casefold()
    if value not in SHOW_CHOICES:
        raise RecipeError(f"'show' must be one of {', '.join(SHOW_CHOICES)}, not {value!r}.")
    return value


def _clue(value: str) -> tuple[re.Pattern[str], str]:
    pattern, _, title = value.partition("=>")
    try:
        compiled = re.compile(pattern.strip())
    except re.error as exc:
        raise RecipeError(f"The clue pattern {pattern.strip()!r} is invalid: {exc}") from exc
    return compiled, title.strip() or "Matched a clue pattern"
