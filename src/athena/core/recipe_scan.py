"""Runs a section's recipes on a file or folder, several at once, and turns their output into
findings. Every run happens in the sandbox, and is added to the section's history.
"""

import inspect
import os
import re
import stat
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path

from athena.core import (
    context_words,
    filetypes,
    history,
    isolated,
    next_steps,
    sandbox,
    settings,
    wordlists,
)
from athena.core.findings import Finding, only_child, scanned_inside, skipped_subfolders_in
from athena.core.flags import find_flags, is_known_flag
from athena.core.recipes import Recipe, Section, load_section
from athena.core.sanitize import sanitize, strip_ansi

MAX_FILES = 2000
MAX_DEPTH = 8
SKIPPED_FOLDERS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_DETAIL_CHARS = 12 * 1024
MAX_CLUES_PER_RUN = 10
# More flag-shaped strings than this from one run, without a known prefix, are summarised.
MAX_LOOSE_FLAGS = 5
WORKERS = max(1, min(4, (os.cpu_count() or 2) // 2))
NO_SANDBOX = (
    "Athena runs recipes itself only inside a sandbox, and bubblewrap isn't installed. "
    "Install it (sudo dnf install bubblewrap) or run these yourself, carefully."
)


class RecipeScanError(Exception):
    """The path can't be scanned."""


@dataclass(frozen=True)
class Job:
    recipe: Recipe
    file: Path
    relative: str


def scan(
    section: str | Section,
    path: str,
    flag_prefix: str = "",
    stop: threading.Event | None = None,
    recursive: bool = False,
) -> Iterator[Finding]:
    """Yield findings from every enabled recipe that applies to each file in path.

    For a folder, only the files directly in it are used unless recursive is set.
    """
    stop = stop or threading.Event()
    loaded = section if isinstance(section, Section) else load_section(section)
    for name, problem in loaded.problems.items():
        yield Finding(name, "warning", "recipe", "A recipe couldn't be loaded", problem)
    recipes = loaded.enabled()
    if not recipes:
        return
    skipped: list[list[str]] = []
    needs_wordlist: dict[str, Recipe] = {}
    root = Path(path.strip()).expanduser()
    if root.is_dir() and not recursive and (child := only_child(root)):
        recursive = True
        yield scanned_inside(child)
    jobs = _jobs(recipes, root, stop, recursive, skipped, needs_wordlist)
    if not sandbox.available():
        yield from _without_sandbox(jobs)
    else:
        yield from run_jobs(loaded.name, jobs, flag_prefix, stop)
    if skipped:
        yield skipped_subfolders_in(root, skipped[0])
    for recipe in needs_wordlist.values():
        yield wordlist_tip(recipe)


def delegated(section: str, with_recipes: bool = True) -> frozenset[str]:
    """Athena's own checks that this section's recipes will do instead, because they can run."""
    if not with_recipes or not sandbox.available():
        return frozenset()
    loaded = load_section(section)
    usable = [recipe for recipe in loaded.enabled() if not recipe.missing_programs()]
    return frozenset().union(*(recipe.replaces for recipe in usable))


def run_one(
    section: str,
    recipe: Recipe,
    file: Path,
    flag_prefix: str = "",
    stop: threading.Event | None = None,
    relative: str | None = None,
) -> Iterator[Finding]:
    """Run a single recipe on a single file, as when running one again from the history."""
    stop = stop or threading.Event()
    job = Job(recipe, file, sanitize(relative or file.name))
    if not sandbox.available():
        yield from _without_sandbox(iter([job]))
        return
    yield from run_jobs(section, iter([job]), flag_prefix, stop)


def run_jobs(
    section: str, jobs: Iterator[Job], flag_prefix: str, stop: threading.Event
) -> Iterator[Finding]:
    with ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="recipe") as pool:
        running: dict[Future, Job] = {}
        for job in jobs:
            while len(running) >= WORKERS * 2:
                yield from _collect(section, running, flag_prefix)
            if stop.is_set():
                break
            extra = (
                {"words.txt": context_words.as_file(job.file)} if job.recipe.uses_context else None
            )
            keep = artifacts_dir(section, job) if job.recipe.keeps_files else None
            future = pool.submit(
                sandbox.run,
                job.recipe.script_for(job.file),
                job.file,
                job.recipe.timeout,
                stop,
                extra,
                keep,
            )
            running[future] = job
        while running:
            yield from _collect(section, running, flag_prefix)


def _collect(section: str, running: dict[Future, Job], prefix: str) -> Iterator[Finding]:
    done, _pending = wait(running, return_when=FIRST_COMPLETED)
    for future in done:
        job = running.pop(future)
        try:
            result = future.result()
        except OSError as exc:
            yield Finding(
                job.relative,
                "warning",
                "recipe",
                f"{job.recipe.title} couldn't run",
                sanitize(str(exc)),
            )
            continue
        commands = job.recipe.commands_for(job.file)
        output = sanitize(strip_ansi(result.output))
        history.append(
            section,
            history.new_entry(
                job.recipe.name,
                job.recipe.title,
                job.file,
                commands,
                result.exit_code,
                result.timed_out,
                output,
            ),
        )
        yield from findings_for(job, result, output, commands, prefix)


def findings_for(
    job: Job, result: sandbox.RunResult, output: str, commands: tuple[str, ...], prefix: str
) -> Iterator[Finding]:
    recipe = job.recipe
    if result.timed_out:
        yield Finding(
            job.relative,
            "warning",
            "recipe",
            f"{recipe.title} timed out",
            f"It ran for {recipe.timeout} seconds. Raise 'timeout' in the recipe if "
            "it needs longer.",
            commands,
        )
    if result.exit_code is None and not result.timed_out:
        return  # Stopped.
    hits = find_flags(output.encode(), prefix, try_xor=False)
    loose = [hit for hit in hits if not is_known_flag(hit.value, prefix)]
    if len(loose) > MAX_LOOSE_FLAGS:
        # Many flag-shaped strings with unknown prefixes means a wordlist or data, not flags.
        hits = [hit for hit in hits if is_known_flag(hit.value, prefix)]
        examples = ", ".join(sanitize(hit.value) for hit in loose[:10])
        yield Finding(
            job.relative,
            "clue",
            "misc",
            f"{len(loose)} flag-like strings",
            f"The '{recipe.title}' recipe found many strings shaped like flags, such as "
            f"{examples}. That usually means a wordlist or data rather than flags. If "
            "you know this competition's prefix, set it to list matching ones.",
            commands,
        )
    for hit in hits:
        yield Finding(
            job.relative,
            "flag",
            "misc",
            sanitize(hit.value),
            f"Found by the '{recipe.title}' recipe, as {hit.how}. Check it before submitting.",
            commands,
        )
    clues = 0
    for line in output.splitlines():
        for pattern, title in recipe.clues:
            if clues < MAX_CLUES_PER_RUN and pattern.search(line):
                clues += 1
                yield Finding(
                    job.relative,
                    "clue",
                    recipe.category or recipe.section,
                    title,
                    f"From the '{recipe.title}' recipe:\n{line.strip()}",
                    commands,
                )
    if result.files:
        folder = str(Path(result.files[0]).parent)
        names = "\n".join(f"  {Path(name).name}" for name in result.files[:20])
        yield Finding(
            job.relative,
            "clue",
            recipe.category or recipe.section,
            f"{recipe.title}: saved {len(result.files)} file{'s' if len(result.files) > 1 else ''}",
            f"{recipe.about}\nSaved in {folder}:\n{names}\nOpen them to look: images open in your "
            "viewer. They came from the challenge, so treat them as untrusted and don't run them.",
            (f"xdg-open {folder}",),
            result.files,
        )
    if not output.strip() or recipe.show == "clues":
        return
    shown = (
        output
        if len(output) <= MAX_DETAIL_CHARS
        else output[:MAX_DETAIL_CHARS]
        + ("\n… cut short here. Press h for the full output in the history.")
    )
    notes = []
    if recipe.about:
        notes.append(recipe.about)
    if result.truncated:
        notes.append(f"The output was cut off at {sandbox.MAX_OUTPUT_BYTES} bytes.")
    if result.exit_code:
        notes.append(f"It exited with code {result.exit_code}.")
    detail = "\n".join(notes + ["", "Output:", shown]).strip()
    yield Finding(job.relative, "output", recipe.section, recipe.title, detail, commands)


def wordlist_tip(recipe: Recipe) -> Finding:
    kinds = recipe.missing_wordlists()
    defaults = [
        entry.name for entry in wordlists.catalogue() if entry.default and entry.category in kinds
    ]
    get = f"athena wordlists get {' '.join(defaults)}" if defaults else "athena wordlists list"
    folders = ", ".join(str(wordlists.root() / kind) for kind in kinds)
    return Finding(
        "",
        "tip",
        recipe.section,
        f"{recipe.title} needs a {' and '.join(kinds)} wordlist",
        f"It didn't run because no {' or '.join(kinds)} wordlist is installed. Download one with "
        f"'{get}', or put your own in {folders}.",
        (get,),
    )


def artifacts_root() -> Path:
    return settings.data_dir() / "artifacts"


def artifacts_dir(section: str, job: "Job") -> Path:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", job.relative).strip("._") or "file"
    return artifacts_root() / section / f"{name}-{job.recipe.name}"


def _without_sandbox(jobs: Iterator[Job]) -> Iterator[Finding]:
    for job in jobs:
        about = f"{job.recipe.about}\n\n" if job.recipe.about else ""
        yield Finding(
            job.relative,
            "tip",
            job.recipe.section,
            job.recipe.title,
            about + NO_SANDBOX,
            job.recipe.commands_for(job.file),
        )


def _jobs(
    recipes: list[Recipe],
    root: Path,
    stop: threading.Event,
    recursive: bool,
    skipped: list[list[str]],
    needs_wordlist: dict[str, Recipe] | None = None,
) -> Iterator[Job]:
    available = [recipe for recipe in recipes if not recipe.missing_programs()]
    usable = [recipe for recipe in available if not recipe.missing_wordlists()]
    waiting = [recipe for recipe in available if recipe.missing_wordlists()]
    for file, relative in _files(root, stop, recursive, skipped):
        try:
            with open(file, "rb") as handle:
                head = handle.read(filetypes.HEAD_BYTES)
        except OSError:
            continue
        kinds = filetypes.kinds_of(file.name, head)
        if needs_wordlist is not None:
            for recipe in waiting:
                if recipe.applies_to(kinds):
                    needs_wordlist.setdefault(recipe.name, recipe)
        for recipe in usable:
            if recipe.applies_to(kinds):
                yield Job(recipe, file, relative)


def _files(
    root: Path,
    stop: threading.Event,
    recursive: bool = False,
    skipped: list[list[str]] | None = None,
) -> Iterator[tuple[Path, str]]:
    if not root.exists() and not root.is_symlink():
        raise RecipeScanError(f"Can't find {sanitize(str(root))}.")
    if _is_regular(root):
        yield root, sanitize(root.name)
        return
    if root.is_symlink() or not root.is_dir():
        return
    count = 0
    for folder, subfolders, files in os.walk(root, followlinks=False, onerror=lambda _e: None):
        current = Path(folder)
        depth = len(current.relative_to(root).parts)
        kept = sorted(
            name for name in subfolders if name not in SKIPPED_FOLDERS and depth < MAX_DEPTH
        )
        if not recursive:
            if kept and skipped is not None:
                skipped.append(list(kept))
            kept = []
        subfolders[:] = kept
        for name in sorted(files):
            if stop.is_set():
                return
            file = current / name
            if not _is_regular(file):
                continue
            count += 1
            if count > MAX_FILES:
                return
            yield file, sanitize(str(file.relative_to(root)))


def _is_regular(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_size > 0


def collect(
    section: str,
    path: str,
    flag_prefix: str = "",
    analyzer: Callable[..., Iterator[Finding]] | None = None,
    recursive: bool = False,
    with_recipes: bool = True,
) -> list[Finding]:
    """Run a tool's own checks and its section's recipes together, for the command line.

    Findings both of them make are kept once. The checks' errors are raised. Recipe errors are
    raised only when there are no checks, since the checks report the same problem.
    """
    found: list[Finding] = []
    recipe_errors: list[RecipeScanError] = []

    def run_recipes() -> None:
        try:
            found.extend(scan(section, path, flag_prefix, recursive=recursive))
        except RecipeScanError as exc:
            recipe_errors.append(exc)

    thread = threading.Thread(target=run_recipes, daemon=True) if with_recipes else None
    if thread is not None:
        thread.start()
    own: list[Finding] = []
    try:
        if analyzer is not None:
            handed_over = delegated(section, with_recipes)
            options = {"recursive": recursive, "delegate": handed_over}
            if with_recipes and "sandboxed" in inspect.signature(analyzer).parameters:
                options["sandboxed"] = True
            # Files from strangers are parsed in the sandbox, when it can run there.
            if isolated.can_isolate(analyzer):
                own = list(
                    isolated.stream(analyzer, path, flag_prefix, stop=threading.Event(), **options)
                )
            else:
                own = list(analyzer(path, flag_prefix, None, **options))
    finally:
        if thread is not None:
            thread.join()
    if analyzer is None and recipe_errors:
        raise recipe_errors[0]
    seen: set[tuple[str, str, str]] = set()
    unique = []
    for finding in own + found:
        if finding.key not in seen:
            seen.add(finding.key)
            unique.append(finding)
    ordered = sorted(unique, key=lambda finding: finding.order)
    guide = next_steps.build(ordered)
    return [guide, *ordered] if guide else ordered
