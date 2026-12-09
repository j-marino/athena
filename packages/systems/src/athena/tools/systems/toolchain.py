"""Finds a language's compiler, and makes it available read-only inside the sandbox.

rustup's `cargo` and `rustc` in ~/.cargo/bin are small programs that look in ~/.rustup, and the
sandbox has no home folder. So Athena asks rustc where its real toolchain is, once, on your system,
and binds only that one folder into the sandbox, read-only, at /toolchain. It's run from / so that a
rust-toolchain file in whatever folder you're in can't change the answer. No level is involved.

A system package needs none of this: /usr is already in the sandbox.

Athena never installs a compiler. If there isn't one, it says how, for you to copy.
"""

import functools
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from athena.tools.systems.levels import Level, Subject

INSIDE = "/toolchain"
# Where a level's programs are looked for, which is the sandbox's PATH and not your own.
LAB_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


@dataclass(frozen=True)
class Toolchain:
    bind: str | None = None  # A folder on your system to show inside the sandbox.
    path: str = LAB_PATH
    found: bool = False
    programs: frozenset[str] = field(default_factory=frozenset)


def _rustc() -> str | None:
    search = os.pathsep.join(
        [os.environ.get("PATH", ""), str(Path.home() / ".cargo" / "bin"), LAB_PATH]
    )
    return shutil.which("rustc", path=search)


def _sysroot() -> Path | None:
    rustc = _rustc()
    if rustc is None:
        return None
    try:
        done = subprocess.run(
            [rustc, "--print", "sysroot"],
            capture_output=True,
            text=True,
            timeout=15,
            cwd="/",
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    root = Path(done.stdout.strip())
    if done.returncode != 0 or not root.is_absolute() or not (root / "bin" / "rustc").is_file():
        return None
    return root


def _bin_names(folder: Path) -> frozenset[str]:
    try:
        return frozenset(entry.name for entry in os.scandir(folder))
    except OSError:
        return frozenset()


def _on_lab_path(names: tuple[str, ...]) -> frozenset[str]:
    return frozenset(name for name in names if shutil.which(name, path=LAB_PATH))


def find(subject: Subject) -> Toolchain:
    """What this language has here."""
    return _find(subject.locate, tuple(subject.programs), _wanted(subject))


@functools.cache
def _find(locate: str, required: tuple[str, ...], wanted: tuple[str, ...]) -> Toolchain:
    """Asked once, because each sandbox start needs it."""
    if locate != "rustc-sysroot":
        have = _on_lab_path(wanted)
        return Toolchain(found=have >= frozenset(required), programs=have)
    root = _sysroot()
    if root is None:
        return Toolchain(programs=_on_lab_path(wanted))
    on_system = root in (Path("/usr"), Path("/usr/local"))
    have = _on_lab_path(wanted) | (frozenset() if on_system else _bin_names(root / "bin"))
    return Toolchain(
        bind=None if on_system else str(root),
        path=LAB_PATH if on_system else f"{INSIDE}/bin:{LAB_PATH}",
        found=have >= frozenset(required),
        programs=have,
    )


def _wanted(subject: Subject) -> tuple[str, ...]:
    names = list(subject.programs)
    for step in subject.steps.values():
        names += step.programs
    return tuple(dict.fromkeys(names))


def missing_for(level: Level, subject: Subject) -> list[str]:
    """What a level needs that this system doesn't have."""
    chain = find(subject)
    needed = [*subject.programs, *level.needs]
    uses = {check["type"] for check in level.checks}
    for kind in ("lint", "format"):
        if kind in uses and kind in subject.steps:
            needed += subject.steps[kind].programs
    return sorted(name for name in set(needed) if name not in chain.programs)


def missing_for_step(step_name: str, subject: Subject) -> list[str]:
    step = subject.steps.get(step_name)
    chain = find(subject)
    return sorted(name for name in (step.programs if step else ()) if name not in chain.programs)


def how_to_get(subject: Subject) -> list[str]:
    """Commands for you to copy. Nothing here ever runs them."""
    lines = [f"{system}: {command}" for system, command in subject.install.items()]
    return [*lines, *subject.install_notes]


def sandbox_words(subject: Subject) -> list[str]:
    """The extra sandbox options this language needs. They come from Athena's own files."""
    chain = find(subject)
    words = ["--setenv", "PATH", chain.path]
    if chain.bind:
        words = ["--ro-bind", chain.bind, INSIDE, *words]
    for name, value in subject.env.items():
        words += ["--setenv", name, value]
    return words
