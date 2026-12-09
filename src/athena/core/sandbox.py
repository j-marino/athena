"""Runs recipe scripts inside a bubblewrap sandbox, so a malicious challenge file can't do harm.

Challenge files are never run on purpose. But tools like binwalk or exiftool have had bugs that let
a crafted file run code, so every recipe runs as if that might happen:

- No network, and new user, process, IPC and hostname namespaces.
- Only the system's programs and libraries, read-only. Your home folder isn't there at all.
- The challenge file is the only file of yours inside, and it's read-only.
- A scratch folder that's thrown away afterwards.
- Limits on time, CPU, memory and file size. Everything inside dies when the recipe ends or
  Athena exits.

Without bubblewrap, Athena doesn't run recipes. It only shows them as commands to try.
"""

import functools
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from athena.core import parts

CHALLENGE_DIR = "/challenge"
WORK_DIR = "/work"
DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 300
MAX_OUTPUT_BYTES = 256 * 1024
MEMORY_KB = 2 * 1024 * 1024
MAX_FILE_KB = 256 * 1024
_SYSTEM_DIRS = ("usr", "bin", "sbin", "lib", "lib32", "lib64", "etc", "opt")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class RunResult:
    output: str
    exit_code: int | None  # None if it was stopped or timed out.
    timed_out: bool = False
    truncated: bool = False
    files: tuple[str, ...] = ()  # What the recipe left in /work/out, copied out for you.


OUT_DIR = f"{WORK_DIR}/out"
MAX_KEPT_FILES = 200
MAX_KEPT_BYTES = 50 * 1024 * 1024


@functools.cache
def available() -> bool:
    """Whether bubblewrap is installed and allowed to make a sandbox here."""
    if shutil.which("bwrap") is None:
        return False
    try:
        check = subprocess.run(
            [*_bwrap_arguments(None), "true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return check.returncode == 0


def inside_path(file: Path) -> str:
    """Where the challenge file appears inside the sandbox. The name is kept for tools that care."""
    name = _SAFE_NAME.sub("_", file.name).lstrip(".") or "file"
    return f"{CHALLENGE_DIR}/{name}"


CONTEXT_DIR = "/context"


def run(
    script: str,
    file: Path,
    timeout: int = DEFAULT_TIMEOUT,
    stop: threading.Event | None = None,
    extra: dict[str, bytes] | None = None,
    out_dir: Path | None = None,
) -> RunResult:
    """Run a bash script in the sandbox, with the file read-only at inside_path(file).

    file can also be a folder, like a git repository. extra adds small files of Athena's own,
    read-only in /context, such as words from the challenge to try as passwords.

    With out_dir, whatever the script writes to /work/out is kept: regular files only, never
    executable, and within MAX_KEPT_FILES and MAX_KEPT_BYTES. They replace out_dir's contents.
    """
    timeout = max(1, min(timeout, MAX_TIMEOUT))
    limits = f"ulimit -t {timeout} -v {MEMORY_KB} -f {MAX_FILE_KB} -c 0 2>/dev/null\n"
    with tempfile.TemporaryDirectory(prefix="athena-context-") as context:
        binds = []
        for name, content in (extra or {}).items():
            source = Path(context) / Path(name).name
            source.write_bytes(content)
            binds += ["--ro-bind", str(source), f"{CONTEXT_DIR}/{source.name}"]
        if binds:
            binds = ["--dir", CONTEXT_DIR, *binds]
        scratch = None
        if out_dir is not None:
            # An empty folder of Athena's, the only writable place outside the sandbox's memory.
            scratch = Path(context) / "out"
            scratch.mkdir(mode=0o700)
            binds += ["--bind", str(scratch), OUT_DIR]
        command = [*_bwrap_arguments(file), *binds, "bash", "--noprofile", "--norc", "-c"]
        result = _run(command + [limits + script], timeout, stop, scratch)
        if scratch is not None and out_dir is not None:
            kept = _keep(scratch, out_dir)
            result = RunResult(
                result.output, result.exit_code, result.timed_out, result.truncated, kept
            )
        return result


def _keep(scratch: Path, out_dir: Path) -> tuple[str, ...]:
    """Copy what a recipe made to out_dir: regular files only, made unrunnable, size-capped."""
    files = []
    total = 0
    for path in sorted(scratch.rglob("*")):
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue  # No links, devices or pipes. Folders are walked into, not copied.
        if len(files) >= MAX_KEPT_FILES or total + info.st_size > MAX_KEPT_BYTES:
            break
        files.append((path, info.st_size))
        total += info.st_size
    if not files:
        return ()
    if out_dir.exists():
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, mode=0o700)
    kept = []
    for path, _size in files:
        relative = path.relative_to(scratch)
        name = "__".join(_SAFE_NAME.sub("_", part).lstrip(".") or "file" for part in relative.parts)
        target = out_dir / name
        try:
            with open(path, "rb") as source, open(target, "xb") as output:
                shutil.copyfileobj(source, output)
            os.chmod(target, 0o644)
        except OSError:
            continue
        kept.append(str(target))
    return tuple(kept)


def _too_big(folder: Path | None) -> bool:
    """Whether a recipe has written far more than Athena would keep, so it's stopped."""
    if folder is None:
        return False
    total = 0
    for path in folder.rglob("*"):
        try:
            total += os.lstat(path).st_size
        except OSError:
            continue
        if total > 2 * MAX_KEPT_BYTES:
            return True
    return False


def _run(
    command: list[str], timeout: int, stop: threading.Event | None, watch: Path | None = None
) -> RunResult:
    with tempfile.TemporaryFile() as output:
        # Output goes to a file, not a pipe, so a noisy tool can't fill memory. ulimit -f caps it.
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        timed_out = stopped = False
        try:
            remaining = float(timeout)
            while True:
                try:
                    process.wait(timeout=min(0.1, remaining))
                    break
                except subprocess.TimeoutExpired:
                    remaining -= 0.1
                    if (stop is not None and stop.is_set()) or _too_big(watch):
                        stopped = True
                    elif remaining <= 0:
                        timed_out = True
                    else:
                        continue
                    process.kill()
                    process.wait()
                    break
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        output.seek(0)
        data = output.read(MAX_OUTPUT_BYTES + 1)
    truncated = len(data) > MAX_OUTPUT_BYTES
    text = data[:MAX_OUTPUT_BYTES].decode("utf-8", "replace")
    exit_code = None if (timed_out or stopped) else process.returncode
    return RunResult(text, exit_code, timed_out, truncated)


def worker_prefix(target: Path) -> list[str] | None:
    """The start of a command that runs Python analysis in the sandbox, or None without one.

    Like recipes, it has no network and no home folder. It sees the scan's target at its real path,
    so relative paths and the commands in findings stay right, and Python and its packages. For a
    single file it sees the folder around it too, since checks read a README beside a challenge.
    """
    if not available():
        return None
    folder = Path.cwd()
    absolute = Path(os.path.abspath(folder / target))
    visible = absolute if absolute.is_dir() else absolute.parent
    arguments = _bwrap_arguments(None)
    for path in _python_paths():
        arguments += ["--ro-bind-try", path, path]
    arguments += ["--dir", str(folder), "--ro-bind-try", str(visible), str(visible)]
    arguments += ["--chdir", str(folder), "--setenv", "PYTHONDONTWRITEBYTECODE", "1"]
    limits = f'ulimit -v {MEMORY_KB} -f {MAX_FILE_KB} -c 0 2>/dev/null; exec "$@"'
    return [*arguments, "bash", "--noprofile", "--norc", "-c", limits, "athena-worker"]


def _python_paths() -> list[str]:
    """Where this Python and its packages are, leaving out what the sandbox already has."""
    places = {sys.prefix, sys.base_prefix, os.path.dirname(os.path.realpath(sys.executable))}
    places.update(entry for entry in sys.path if entry and os.path.isdir(entry))
    system = tuple(f"/{name}/" for name in _SYSTEM_DIRS)
    return sorted(
        place for place in places if os.path.isabs(place) and not f"{place}/".startswith(system)
    )


def _system_binds() -> list[str]:
    arguments: list[str] = []
    for name in _SYSTEM_DIRS:
        path = Path("/") / name
        if path.is_symlink():
            arguments += ["--symlink", os.readlink(path), str(path)]
        elif path.is_dir():
            arguments += ["--ro-bind", str(path), str(path)]
    return arguments


LAB_DIR = "/lab"
LAB_CONTROL_DIR = "/athena"


def lab_arguments(
    lab: Path,
    control: Path | None = None,
    *,
    read_only: bool = False,
    interactive: bool = False,
    workdir: str = LAB_DIR,
    env: dict[str, str] | None = None,
) -> list[str]:
    """The sandbox for a game level. It differs from a recipe's in what a level needs.

    The learner's folder is writable and outlives the run, and there's no time limit. There's no
    network, no home folder, and none of your files: your git config and credentials aren't there.

    An interactive lab leaves out --new-session, which would stop a shell using its terminal. So it
    must only ever be given a private terminal of its own (see tools/games/play.py), so that nothing
    run inside can type into yours.
    """
    arguments = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--hostname",
        "athena-lab",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "--setenv",
        "HOME",
        LAB_DIR,
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "GIT_CONFIG_NOSYSTEM",
        "1",
        "--setenv",
        "TERM",
        os.environ.get("TERM", "xterm") if interactive else "dumb",
    ]
    if not interactive:
        arguments.append("--new-session")
    arguments += _system_binds()
    arguments += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    arguments += ["--ro-bind" if read_only else "--bind", str(lab), LAB_DIR]
    if control is not None:
        arguments += ["--ro-bind", str(control), LAB_CONTROL_DIR]
        for name in ("passwd", "group"):
            arguments += ["--ro-bind-try", str(control / name), f"/etc/{name}"]
    for name, value in (env or {}).items():
        arguments += ["--setenv", name, value]
    return [*arguments, "--chdir", workdir]


def run_in_lab(
    lab: Path,
    command: list[str],
    *,
    read_only: bool = False,
    timeout: int = 20,
    env: dict[str, str] | None = None,
    workdir: str = LAB_DIR,
    stop: threading.Event | None = None,
) -> RunResult:
    """Run something in a level's sandbox without a terminal: setup, a check or a solution."""
    arguments = lab_arguments(lab, read_only=read_only, workdir=workdir, env=env)
    return _run([*arguments, *command], max(1, min(timeout, MAX_TIMEOUT)), stop)


def _bwrap_arguments(file: Path | None) -> list[str]:
    arguments = [
        "bwrap",
        "--unshare-all",  # No network, and its own users, processes, IPC and hostname.
        "--die-with-parent",
        "--new-session",  # Stops the sandbox typing into Athena's terminal.
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "--setenv",
        "HOME",
        WORK_DIR,
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "TERM",
        "dumb",
        "--setenv",
        "NO_COLOR",
        "1",
    ]
    arguments += _system_binds()
    arguments += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        WORK_DIR,
        "--chdir",
        WORK_DIR,
    ]
    # Data recipes may read, like wordlists, read-only.
    for provider in parts.providers("recipe_text"):
        for source, target in provider.sandbox_binds():
            arguments += ["--ro-bind-try", source, target]
    if file is not None:
        arguments += ["--dir", CHALLENGE_DIR, "--ro-bind", str(file), inside_path(file)]
    return arguments
