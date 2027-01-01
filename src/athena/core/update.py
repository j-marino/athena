"""Updating Athena from its git checkout, without touching anything of yours.

Your recipes are in ~/.config/athena/, and your wordlists, history, progress and profiles are in
~/.local/share/athena/. None of those are in the checkout, so pulling an update can't overwrite
them. Athena's own recipes may change in an update: your copies of them stay as they are, and
Athena tells you when the original has changed (see `athena recipes diff`).
"""

import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path


class UpdateError(Exception):
    """Athena can't be updated automatically."""


@dataclass(frozen=True)
class Source:
    folder: Path
    extras: tuple[str, ...]

    @property
    def requirement(self) -> str:
        extras = f"[{','.join(self.extras)}]" if self.extras else ""
        return f"{self.folder}{extras}"


def find_source() -> Source:
    """The checkout Athena was installed from with `uv tool install`, from uv's receipt."""
    uv = shutil.which("uv")
    if uv is None:
        raise UpdateError("uv isn't installed, so Athena can't find how it was installed.")
    try:
        tools = subprocess.run(
            [uv, "tool", "dir"], capture_output=True, text=True, check=True, timeout=30
        ).stdout.strip()
        receipt = tomllib.loads((Path(tools) / "athena" / "uv-receipt.toml").read_text())
    except (OSError, subprocess.SubprocessError, tomllib.TOMLDecodeError) as exc:
        raise UpdateError(
            "Athena wasn't installed with 'uv tool install', so update it the way you installed it."
        ) from exc
    for requirement in receipt.get("tool", {}).get("requirements", []):
        if requirement.get("name") == "athena" and requirement.get("directory"):
            folder = Path(requirement["directory"])
            if not (folder / ".git").exists():
                raise UpdateError(f"{folder} isn't a git checkout, so there's nothing to pull.")
            return Source(folder, tuple(requirement.get("extras", [])))
    raise UpdateError("Athena wasn't installed from a local checkout, so there's nothing to pull.")


def local_changes(source: Source) -> list[str]:
    """Files changed in the checkout, which a pull could conflict with."""
    result = _git(source, "status", "--porcelain", "--untracked-files=no")
    return [line for line in result.splitlines() if line.strip()]


def misplaced_recipes(source: Source) -> list[Path]:
    """Recipes added inside the checkout, which belong in your own folder instead."""
    result = _git(source, "ls-files", "--others", "--exclude-standard", "packages", "src")
    return [source.folder / line for line in result.splitlines() if line.endswith(".sh")]


def pull(source: Source) -> str:
    return _git(source, "pull", "--ff-only")


def reinstall(source: Source) -> None:
    # Not --force: that keeps old builds of the parts, whose version never changes.
    uv = shutil.which("uv")
    if uv is None:
        raise UpdateError("uv isn't installed.")
    try:
        subprocess.run(
            [uv, "tool", "install", "--reinstall", source.requirement], check=True, timeout=900
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError(f"Reinstalling failed: {exc}") from exc


def with_parts(source: Source, names: list[str]) -> Source:
    """The same install, with these parts added. Reinstalling replaces what's there, so all of
    what's installed has to be named, or it would be removed.
    """
    return Source(source.folder, tuple(sorted({*source.extras, *names})))


def without_parts(source: Source, names: list[str], every: list[str]) -> Source:
    """The same install, without these parts. `all` and `snip` are spelled out first."""
    current = set(source.extras)
    keep_snip = "snip" in current
    if current & {"all", "snip"}:
        current = {*current - {"all", "snip"}, *every}
    current -= set(names)
    if keep_snip and "screen" in current:
        current = {*current - {"screen"}, "snip"} if set(every) <= current | set(names) else current
    return Source(source.folder, tuple(sorted(current)))


def command_for(source: Source) -> list[str]:
    """What reinstalling will run, to show first."""
    return ["uv", "tool", "install", "--reinstall", source.requirement]


def _git(source: Source, *args: str) -> str:
    git = shutil.which("git")
    if git is None:
        raise UpdateError("git isn't installed.")
    try:
        result = subprocess.run(
            [git, "-C", str(source.folder), *args],
            capture_output=True,
            text=True,
            timeout=300,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError(f"git failed: {exc}") from exc
    if result.returncode != 0:
        raise UpdateError(f"git {args[0]} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout
