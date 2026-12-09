"""The `container` backend: real containers, with podman and a store of their own.

This is the one thing in games that runs outside bubblewrap, because rootless podman can't run
inside it. So podman's service runs on your system, and the learner's shell in the sandbox talks to
it over a private socket. It never uses your Docker daemon, your ~/.docker, or your own podman
images: every setting that could reach those points at a throwaway folder instead.

Anyone holding that socket could ask podman to mount any folder you can read. The `docker` and
`podman` commands in the lab refuse that, along with other things a learner could do by mistake, but
a person could get round them on purpose. That's accepted because only Athena's own levels can use
this backend, and the threat is a mistake and not an attacker. See docs/plan.md, section 7.3.3.
"""

import functools
import hashlib
import os
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from athena.core import sandbox
from athena.tools.games import downloads

SOCKET_IN_LAB = "/run/athena-podman.sock"
SOCKET_NAME = "s.sock"
START_SECONDS = 20
STORE_LIMIT_KB = 2 * 1024 * 1024
SERVICE_MEMORY = "2G"
SERVICE_TASKS = 768
PULL_SECONDS = 300
WHAT_THIS_IS = (
    "The docker command here is really podman, which takes the same commands. It has private "
    "images and containers of its own, and can't see yours. There's no internet."
)
# Podman starts netavark, which would use systemd-run to start the DNS server. That would put it
# outside the scope Athena stops at the end, and it needs a connection this private setup hasn't
# got. This runs the program directly instead, as podman does on a system with no systemd.
_SHIM = """#!/bin/sh
while [ "${1#-}" != "$1" ]; do shift; done
exec "$@"
"""
_BLOCKED = (
    "docker.io",
    "quay.io",
    "ghcr.io",
    "gcr.io",
    "registry.k8s.io",
    "registry.fedoraproject.org",
    "registry.access.redhat.com",
    "mcr.microsoft.com",
    "public.ecr.aws",
)
_WATCHDOG = r"""
"$@" &
service=$!
while kill -0 "$ATHENA_OWNER" 2>/dev/null && kill -0 "$service" 2>/dev/null; do
  sleep 2
done
XDG_RUNTIME_DIR=$ATHENA_REAL_RUNTIME systemctl --user kill --signal=SIGKILL "$ATHENA_UNIT"
"""
# What the lab's docker and podman commands are. @REAL@ is the real podman's path.
TOOL_FILE = Path(__file__).resolve().parent / "data" / "lab-docker.sh"
LIBRARY = r"""
# lab_start_again NAME...: start containers again, for when someone comes back to a level. Leaving
# stops them all. The first time, they don't exist yet, and that's fine.
lab_start_again() {
  local name
  for name in "$@"; do
    docker start "$name" >/dev/null 2>&1 || true
  done
}
"""


class ContainerError(Exception):
    """Podman's private service couldn't be used."""


def write_tools(control: Path, real: str | None = None) -> None:
    """Put the lab's docker and podman commands where its PATH will look first."""
    folder = control / "bin"
    folder.mkdir(mode=0o700, exist_ok=True)
    template = TOOL_FILE.read_text(encoding="utf-8")
    text = template.replace("@REAL@", real or shutil.which("podman") or "/usr/bin/podman")
    for name in ("docker", "podman"):
        path = folder / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)


def _registries(blocked: bool) -> str:
    lines = ['unqualified-search-registries = ["docker.io"]', 'short-name-mode = "permissive"']
    if blocked:
        for name in _BLOCKED:
            lines += ["[[registry]]", f'location = "{name}"', "blocked = true"]
    return "\n".join(lines) + "\n"


def _claim_private_folder(store: Path) -> Path:
    """A folder of our own with a short name, the same each time for the same store.

    Podman's database remembers the run folder and refuses a different one, so it can't be random.
    It's made fresh each time, which is also how podman learns that its containers have stopped.
    """
    digest = hashlib.sha256(str(store).encode()).hexdigest()[:12]
    temp = Path(tempfile.gettempdir()) / f"ath-{os.getuid()}-{digest}"
    for _attempt in range(2):
        try:
            temp.mkdir(mode=0o700)
            return temp
        except FileExistsError:
            found = temp.lstat()
            if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.getuid():
                raise ContainerError(f"{temp} isn't Athena's, so it wasn't used.") from None
            if _service_answers(temp / SOCKET_NAME):
                raise ContainerError(
                    "This level is already open somewhere else. Leave it there first."
                ) from None
            _remove_private(temp)
    raise ContainerError(f"{temp} couldn't be made.")


def _service_answers(path: Path) -> bool:
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(1)
        try:
            probe.connect(str(path))
        except OSError:
            return False
    return True


def _private_folder(store: Path, *, blocked: bool = True) -> Path:
    """Settings that keep podman away from anything of yours. Short, for socket paths."""
    temp = _claim_private_folder(store)
    for name in ("home", "run", "shim", "networks"):
        (temp / name).mkdir(mode=0o700)
    (temp / "shim" / "systemd-run").write_text(_SHIM, encoding="utf-8")
    (temp / "shim" / "systemd-run").chmod(0o755)
    networks = store / "networks"
    networks.mkdir(parents=True, exist_ok=True)
    (store / "tmp").mkdir(exist_ok=True)
    (temp / "containers.conf").write_text(
        f"""[containers]
label = false
netns = "none"
log_driver = "k8s-file"
[engine]
cgroup_manager = "cgroupfs"
events_logger = "file"
image_build_format = "docker"
stop_timeout = 2
[network]
network_config_dir = "{networks}"
""",
        encoding="utf-8",
    )
    (temp / "storage.conf").write_text(
        f"""[storage]
driver = "overlay"
graphroot = "{store}"
runroot = "{temp}/runroot"
""",
        encoding="utf-8",
    )
    (temp / "registries.conf").write_text(_registries(blocked), encoding="utf-8")
    return temp


def _environment(temp: Path, store: Path) -> dict[str, str]:
    """Everything podman reads, pointing at the private folder. Nothing of yours is passed on."""
    home = temp / "home"
    return {
        "PATH": f"{temp}/shim:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "XDG_RUNTIME_DIR": str(temp / "run"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "TMPDIR": str(store / "tmp"),
        "CONTAINERS_CONF": str(temp / "containers.conf"),
        "CONTAINERS_STORAGE_CONF": str(temp / "storage.conf"),
        "CONTAINERS_REGISTRIES_CONF": str(temp / "registries.conf"),
    }


def _flags(temp: Path, store: Path) -> list[str]:
    return ["--root", str(store), "--runroot", f"{temp}/runroot", "--tmpdir", f"{temp}/libpod"]


def _real_runtime() -> str | None:
    """The real folder with your user's systemd in it. Tests point XDG_RUNTIME_DIR elsewhere."""
    for candidate in (os.environ.get("XDG_RUNTIME_DIR"), f"/run/user/{os.getuid()}"):
        if candidate and Path(candidate, "bus").exists():
            return candidate
    return None


@functools.cache
def _scopes_work() -> bool:
    runtime = _real_runtime()
    if runtime is None or shutil.which("systemd-run") is None:
        return False
    try:
        done = subprocess.run(
            ["systemd-run", "--user", "--scope", "--quiet", "--collect", "--", "true"],
            env={"PATH": os.environ.get("PATH", ""), "XDG_RUNTIME_DIR": runtime},
            capture_output=True,
            timeout=10,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _has_subordinate_ids() -> bool:
    import pwd

    try:
        name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return False
    uid = str(os.getuid())
    for file in ("/etc/subuid", "/etc/subgid"):
        try:
            lines = Path(file).read_text(encoding="utf-8").splitlines()
        except OSError:
            return False
        if not any(line.split(":")[0] in (name, uid) for line in lines):
            return False
    return True


def why_not() -> str:
    """Why this system can't run these levels yet, in plain words, or nothing if it can."""
    if not _has_subordinate_ids():
        return (
            "Rootless podman needs a range of user IDs for you in /etc/subuid and /etc/subgid, and "
            "there isn't one. Your system's podman guide says how to add one."
        )
    if not _scopes_work():
        return (
            "These levels need your user's systemd, so that everything they start can be stopped "
            "cleanly at the end, and it couldn't be used here."
        )
    if not downloads.present("docker"):
        return (
            f"These levels need one small image ({downloads.total_size('docker') / 1e6:.0f} MB). "
            "'athena games get docker' shows what it is and asks first."
        )
    return ""


def _kill_pause(temp: Path) -> None:
    """Rootless podman leaves one small process behind per private folder. This one is ours."""
    try:
        pid = int((temp / "run" / "libpod" / "tmp" / "pause.pid").read_text(encoding="utf-8"))
        os.kill(pid, signal.SIGKILL)
    except (OSError, ValueError):
        pass


def _remove_private(temp: Path) -> None:
    _kill_pause(temp)
    shutil.rmtree(temp, ignore_errors=True)


def wipe(run: Path) -> None:
    """Remove a level's store. Some files belong to a container's users, so only podman can."""
    store = run / "store"
    if not store.exists():
        return
    podman = shutil.which("podman")
    if podman is not None:
        try:
            temp = _private_folder(store)
        except ContainerError:
            return
        targets = [str(run / name) for name in ("store", "lab", "state")]
        try:
            subprocess.run(
                [
                    podman,
                    *_flags(temp, store),
                    "unshare",
                    "rm",
                    "-rf",
                    *targets,
                ],
                env=_environment(temp, store),
                capture_output=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        _remove_private(temp)
    # What's left is what podman's user namespace had mounted, now only empty folders.
    shutil.rmtree(store, ignore_errors=True)


def _store_kb(store: Path) -> int:
    try:
        done = subprocess.run(
            ["du", "-sk", "--one-file-system", str(store)],
            capture_output=True,
            text=True,
            timeout=10,
            stdin=subprocess.DEVNULL,
        )
        return int(done.stdout.split()[0])
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return 0


class Service:
    """One level's private podman, running for as long as someone is in the level."""

    def __init__(self, run: Path, lab: Path) -> None:
        self.run = run
        self.lab = lab
        self.store = run / "store"
        self.temp: Path | None = None
        self.unit = ""
        self.process: subprocess.Popen | None = None

    def start(self) -> None:
        self.store.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.temp = _private_folder(self.store)
        except OSError as exc:
            raise ContainerError(f"A private folder for podman couldn't be made: {exc}") from exc
        self.unit = f"athena-games-podman-{self.temp.name}"
        runtime = _real_runtime()
        if runtime is None:
            raise ContainerError("These levels need your user's systemd, and it wasn't found.")
        try:
            self._start_scope(runtime)
            self._wait_for_socket()
            self._load_image()
        except ContainerError:
            self.stop()
            raise

    def _start_scope(self, runtime: str) -> None:
        assert self.temp is not None
        path = self.temp / SOCKET_NAME
        limits = {
            "MemoryMax": SERVICE_MEMORY,
            "MemorySwapMax": "0",
            "TasksMax": str(SERVICE_TASKS),
            # Containers often ignore a polite stop, and there's nothing here worth waiting for.
            "TimeoutStopSec": "1",
            "OOMPolicy": "continue",
        }
        properties = [word for key, value in limits.items() for word in ("-p", f"{key}={value}")]
        environment = _environment(self.temp, self.store) | {
            "ATHENA_OWNER": str(os.getpid()),
            "ATHENA_UNIT": f"{self.unit}.scope",
            "ATHENA_REAL_RUNTIME": runtime,
        }
        words = [f"{name}={value}" for name, value in environment.items()]
        service = ["podman", *_flags(self.temp, self.store), "system", "service", "--time=0"]
        log = (self.temp / "service.log").open("wb")
        self.process = subprocess.Popen(
            [
                "systemd-run",
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                f"--unit={self.unit}",
                *properties,
                "--",
                "env",
                "-i",
                *words,
                "bash",
                "-c",
                _WATCHDOG,
                "athena-watchdog",
                *service,
                f"unix://{path}",
            ],
            env={"PATH": os.environ.get("PATH", ""), "XDG_RUNTIME_DIR": runtime},
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        log.close()

    def _wait_for_socket(self) -> None:
        assert self.temp is not None and self.process is not None
        path = self.temp / SOCKET_NAME
        end = time.monotonic() + START_SECONDS
        while time.monotonic() < end:
            try:
                if stat.S_ISSOCK(path.stat().st_mode):
                    return
            except OSError:
                pass
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        raise ContainerError(f"Podman's private service didn't start. {self._log_tail()}".strip())

    def _log_tail(self) -> str:
        assert self.temp is not None
        try:
            return (self.temp / "service.log").read_text(encoding="utf-8", errors="replace")[-300:]
        except OSError:
            return ""

    def _client(self, *arguments: str) -> None:
        """Ask the service for something, from here. It only ever handles a plain image file."""
        assert self.temp is not None
        url = f"unix://{self.temp / SOCKET_NAME}"
        done = subprocess.run(
            ["podman", "--remote", "--url", url, *arguments],
            env=_environment(self.temp, self.store),
            capture_output=True,
            text=True,
            timeout=60,
            stdin=subprocess.DEVNULL,
        )
        if done.returncode != 0:
            raise ContainerError(f"Podman said: {done.stderr[-300:]}")

    def _load_image(self) -> None:
        """Put the one image in this level's store, the first time only."""
        marker = self.store / "image-loaded"
        if marker.exists():
            return
        if not downloads.image_file().is_file():
            raise ContainerError("The image isn't here. 'athena games get docker' fetches it.")
        pinned = f"{downloads.ALPINE}:{downloads.ALPINE_TAG}"
        try:
            self._client("load", "-q", "-i", str(downloads.image_file()))
            self._client("tag", pinned, f"{downloads.ALPINE}:latest")
        except (OSError, subprocess.SubprocessError) as exc:
            raise ContainerError(f"The image couldn't be loaded: {exc}") from exc
        marker.touch()

    def sandbox_options(self, state: Path) -> dict:
        """What the lab's sandbox gets: this socket and nothing else of podman's."""
        assert self.temp is not None
        path = f"{sandbox.LAB_CONTROL_DIR}/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        return {
            "binds": (
                (str(self.temp / SOCKET_NAME), SOCKET_IN_LAB),
                (str(state), sandbox.LAB_STATE_DIR),
            ),
            "env": {
                "PATH": path,
                "CONTAINER_HOST": f"unix://{SOCKET_IN_LAB}",
                "ATHENA_LAB_REAL": str(self.lab),
                "ATHENA_STATE": sandbox.LAB_STATE_DIR,
            },
        }

    def too_big(self) -> bool:
        return _store_kb(self.store) > STORE_LIMIT_KB

    def stop(self) -> None:
        """Stop every process this level's podman started. Its containers go with them."""
        runtime = _real_runtime()
        if runtime and self.unit:
            subprocess.run(
                ["systemctl", "--user", "kill", "--signal=SIGKILL", f"{self.unit}.scope"],
                env={"PATH": os.environ.get("PATH", ""), "XDG_RUNTIME_DIR": runtime},
                capture_output=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        if self.process is not None:
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None
        if self.temp is not None:
            _remove_private(self.temp)
            self.temp = None


def fetch_image(tell: Callable[[str], None] | None = None) -> None:
    """Pull the pinned image into a throwaway store, and keep it as a plain file."""
    if shutil.which("podman") is None:
        raise downloads.DownloadError("The Docker levels need podman, which isn't installed.")
    final = downloads.image_file()
    final.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    work = Path(tempfile.mkdtemp(dir=final.parent, prefix=".partial-"))
    store = work / "store"
    store.mkdir(mode=0o700)
    temp = _private_folder(store, blocked=False)
    environment = _environment(temp, store)
    pinned = f"{downloads.ALPINE}@{downloads.ALPINE_DIGEST}"
    named = f"{downloads.ALPINE}:{downloads.ALPINE_TAG}"
    partial = work / "image.tar"
    steps = (
        ["pull", "-q", pinned],
        ["tag", pinned, named],
        ["save", "-q", "-o", str(partial), named],
    )

    def podman(words: list[str]) -> None:
        done = subprocess.run(
            ["podman", *_flags(temp, store), *words],
            env=environment,
            capture_output=True,
            text=True,
            timeout=PULL_SECONDS,
            stdin=subprocess.DEVNULL,
        )
        if done.returncode != 0:
            raise downloads.DownloadError(f"Podman couldn't get the image: {done.stderr[-300:]}")

    if tell:
        tell(f"Getting {named}, pinned to {downloads.ALPINE_DIGEST[:19]}...")
    try:
        for step in steps:
            podman(step)
        partial.replace(final)
    except (OSError, subprocess.SubprocessError) as exc:
        raise downloads.DownloadError(f"Podman couldn't get the image: {exc}") from exc
    finally:
        wipe(work)
        _remove_private(temp)
        shutil.rmtree(work, ignore_errors=True)
