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
# A program that crashes in the sandbox shouldn't reach your system's crash reporter. With a crash
# reporter like systemd-coredump, the kernel ignores a core limit of 0 and logs every crash, which
# fills crash viewers. It skips the reporter only for a limit of exactly 1 byte. bash's ulimit
# counts in kilobytes, so prlimit sets that, and ulimit -c 0 is the fallback if prlimit is missing.
NO_CRASH_REPORTS = "prlimit --pid $$ --core=1:1 2>/dev/null || ulimit -c 0 2>/dev/null; "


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
    limits = f"{NO_CRASH_REPORTS}ulimit -t {timeout} -v {MEMORY_KB} -f {MAX_FILE_KB} 2>/dev/null\n"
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
LAB_SECRET_DIR = "/athena-secret"
LAB_STATE_DIR = "/athena-state"
LAB_PROGRAMS_DIR = "/athena-programs"
# Enough for a shell, its programs and a few lab services, and far too few to slow the machine.
LAB_TASKS = 256
LAB_MEMORY_KB = MEMORY_KB
LAB_TMP_BYTES = 256 * 1024 * 1024
# The whole level's folder. One file is capped by ulimit -f, but many files could still fill a disk.
LAB_DISK_KB = 1024 * 1024
LAB_WATCH_SECONDS = 2


@functools.cache
def _bwrap_can_size_tmpfs() -> bool:
    """Bubblewrap only has --size from version 0.9, and a tmpfs is otherwise half of memory."""
    try:
        done = subprocess.run(["bwrap", "--help"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return "--size" in done.stdout


def _tasks_limit_is_per_sandbox() -> bool:
    """Since Linux 5.14, ulimit -u set inside a user namespace counts only that namespace.

    On older kernels it counts all of a person's processes, so a desktop already over the limit
    couldn't start anything in the lab. Those get no process limit from ulimit.
    """
    match = re.match(r"(\d+)\.(\d+)", os.uname().release)
    return bool(match) and (int(match[1]), int(match[2])) >= (5, 14)


def _scope_properties(memory_kb: int = LAB_MEMORY_KB, tasks: int = LAB_TASKS) -> list[str]:
    properties = (
        f"TasksMax={tasks}",
        f"MemoryMax={memory_kb * 1024}",
        # Swapping a runaway program would slow the whole machine, rather than just stopping it.
        "MemorySwapMax=0",
        # Stop only the program that went over, not the learner's shell and everything else.
        "OOMPolicy=continue",
    )
    return [word for item in properties for word in ("-p", item)]


_SCOPE_BASE = ["systemd-run", "--user", "--scope", "--quiet", "--collect"]
# Since version 254, systemd-run fills in ${VAR} in a command from your own environment before the
# sandbox starts. A level's script could then read your environment, so this must be off. Older
# versions don't have the option because they don't do this.
_NO_EXPANDING = "--expand-environment=no"


@functools.cache
def _scope_works(_runtime_dir: str | None) -> tuple[str, ...]:
    """The words that start a limited scope, or nothing if systemd can't really apply the limits.

    Not every system delegates these controllers, so this reads back what was applied.
    """
    if shutil.which("systemd-run") is None:
        return ()
    script = (
        'c=$(sed -n "s/^0:://p" /proc/self/cgroup); '
        'cat "/sys/fs/cgroup$c/pids.max" "/sys/fs/cgroup$c/memory.max"'
    )
    wanted = [str(LAB_TASKS), str(LAB_MEMORY_KB * 1024)]
    for base in ([*_SCOPE_BASE, _NO_EXPANDING], _SCOPE_BASE):
        try:
            done = subprocess.run(
                [*base, *_scope_properties(), "--", "sh", "-c", script],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return ()
        if done.returncode == 0 and done.stdout.split() == wanted:
            return tuple(base)
    return ()


def lab_scope(memory_kb: int = LAB_MEMORY_KB, tasks: int = LAB_TASKS) -> list[str]:
    """Words that put a lab under a cgroup limit, or nothing if this system can't do that.

    A cgroup is the stronger limit: it counts every process and all memory, including what's kept
    in the lab's in-memory folders. It costs about 40 ms, so it's used for a lab's shell, setup and
    solutions, and not for the small read-only checks that run after every command.
    """
    base = _scope_works(os.environ.get("XDG_RUNTIME_DIR"))
    return [*base, *_scope_properties(memory_kb, tasks), "--"] if base else []


def lab_limits(memory: bool = True, tasks: int = LAB_TASKS) -> list[str]:
    """Words that set limits from inside the sandbox, and then run the command that follows.

    They're set inside on purpose. There, ulimit -u counts only the sandbox's own processes. It's
    the fallback for a fork bomb when there's no cgroup, and it's harmless alongside one.
    """
    limits = [f"-f {MAX_FILE_KB}"]
    if _tasks_limit_is_per_sandbox():
        limits.append(f"-u {tasks}")
    if memory:
        limits.append(f"-v {LAB_MEMORY_KB}")
    script = NO_CRASH_REPORTS + "".join(f"ulimit {limit} 2>/dev/null; " for limit in limits)
    return ["bash", "-c", f'{script}exec "$@"', "athena-lab"]


def lab_disk_kb(lab: Path) -> int | None:
    """How much a level's folder holds, or None if that couldn't be found in time.

    It's measured from a read-only sandbox, so Athena never walks a folder a level wrote to.
    """
    arguments = lab_arguments(lab, read_only=True)
    command = [*arguments, *lab_limits(), "du", "-sk", "--one-file-system", LAB_DIR]
    done = _run(command, 10, None)
    if done.exit_code is None:
        return None
    # du also complains about unreadable folders, and still prints the total last.
    match = re.match(r"(\d+)\s", done.output.strip().splitlines()[-1]) if done.output else None
    return int(match[1]) if match else None


def lab_too_big(lab: Path) -> bool:
    """A folder too large to measure in ten seconds counts as too big."""
    size = lab_disk_kb(lab)
    return size is None or size > LAB_DISK_KB


def lab_arguments(
    lab: Path,
    control: Path | None = None,
    *,
    read_only: bool = False,
    interactive: bool = False,
    workdir: str = LAB_DIR,
    env: dict[str, str] | None = None,
    secret: Path | None = None,
    secret_writable: bool = False,
    binds: tuple[tuple[str, str], ...] = (),
    read_only_binds: tuple[tuple[str, str], ...] = (),
) -> list[str]:
    """The sandbox for a game level. It differs from a recipe's in what a level needs.

    The learner's folder is writable and outlives the run, and there's no time limit. There's no
    network, no home folder, and none of your files: your git config and credentials aren't there.

    An interactive lab leaves out --new-session, which would stop a shell using its terminal. So it
    must only ever be given a private terminal of its own (see tools/games/play.py), so that nothing
    run inside can type into yours.

    `secret` holds what only setup and checks may see, like the answer to a level. The learner's
    shell is never given it.

    `binds` and `read_only_binds` are for Athena's own backends, never for a level to name: a
    private podman socket, a level's state folder, and the Kubernetes programs it downloaded.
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
    # In-memory folders are capped, and /dev is read-only, so they can't quietly use up memory on a
    # system where there's no cgroup to count them.
    size = ["--size", str(LAB_TMP_BYTES)] if _bwrap_can_size_tmpfs() else []
    arguments += ["--proc", "/proc", "--dev", "/dev"]
    arguments += [*size, "--tmpfs", "/dev/shm", "--remount-ro", "/dev", *size, "--tmpfs", "/tmp"]
    # Empty: your session's sockets stay out, and systemd-analyze has a place to work in.
    arguments += [*size, "--tmpfs", "/run"]
    # ssh refuses files owned by a user the sandbox can't see, and root isn't mapped in here. Labs
    # also have no need of your machine's ssh settings.
    if os.path.isdir("/etc/ssh"):
        arguments += ["--tmpfs", "/etc/ssh"]
    arguments += ["--ro-bind" if read_only else "--bind", str(lab), LAB_DIR]
    if control is not None:
        arguments += ["--ro-bind", str(control), LAB_CONTROL_DIR]
        for name in ("passwd", "group"):
            arguments += ["--ro-bind-try", str(control / name), f"/etc/{name}"]
    if secret is not None:
        arguments += ["--bind" if secret_writable else "--ro-bind", str(secret), LAB_SECRET_DIR]
    for source, target in binds:
        arguments += ["--bind", source, target]
    for source, target in read_only_binds:
        arguments += ["--ro-bind", source, target]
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
    secret: Path | None = None,
    secret_writable: bool = False,
    extra: list[str] | None = None,
) -> RunResult:
    """Run something in a level's sandbox without a terminal: setup, a check or a solution.

    `extra` is more bubblewrap options, like a read-only bind of a compiler's folder. It can add to
    what the sandbox holds, so only a caller's fixed words belong in it, never a level's text.
    """
    arguments = [
        *lab_arguments(
            lab,
            read_only=read_only,
            workdir=workdir,
            env=env,
            secret=secret,
            secret_writable=secret_writable,
        ),
        *(extra or []),
    ]
    limit = max(1, min(timeout, MAX_TIMEOUT))
    if read_only:
        return _run([*arguments, *lab_limits(), *command], limit, stop)
    scope = lab_scope()
    full = [*scope, *arguments, *lab_limits(memory=not scope), *command]
    return _watching_disk(lab, full, limit, stop)


def _watching_disk(
    lab: Path, command: list[str], timeout: int, stop: threading.Event | None
) -> RunResult:
    """Run something that can write, and stop it if the level's folder grows too far."""
    stop = stop or threading.Event()
    finished = threading.Event()

    def watch() -> None:
        while not finished.wait(LAB_WATCH_SECONDS):
            if lab_too_big(lab):
                stop.set()
                return

    threading.Thread(target=watch, daemon=True).start()
    try:
        return _run(command, timeout, stop)
    finally:
        finished.set()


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
