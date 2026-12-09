"""The `netlab` backend: a level that needs live things, like a network, servers or processes.

It's the same sandbox as any other level, plus a private network of its own. Inside, a nested user
namespace lets the lab change that network without any real privileges, so `ip` and `nft` work and
nothing outside can be touched. Other "computers" are extra network namespaces: they have their own
addresses and name, but share the lab's files, and levels say so.

A separate read-only sandbox can't see any of this, so checks on live state are passed to a small
helper running inside the lab. A learner can kill or fool it, which only affects their own game.
Nothing here survives leaving: a level's [setup].boot script starts it all again each time.
"""

import base64
import functools
import os
import select
import shlex
import shutil
import subprocess
import time
from pathlib import Path

from athena.core import sandbox
from athena.tools.games import cluster, containers
from athena.tools.games.levels import LAB_PATH, Level

IN, OUT = "live-in", "live-out"
UNAVAILABLE = "@@athena-unavailable@@"
START_SECONDS = 15
DEFAULT_CALL_SECONDS = 8
MAX_OUTPUT = 65536
# --keep-caps gives programs the namespace's powers without being root, so ssh and git still see
# the learner's own user. They only reach this lab's network.
UNSHARE = ["unshare", "-U", "--map-current-user", "-n", "--keep-caps"]
_CONTROL = sandbox.LAB_CONTROL_DIR

_NETLIB = r"""
# For a level's boot script: other computers, the wires between them, and services.
_LAB=/tmp/lab
mkdir -p "$_LAB/hosts" "$_LAB/logs"

# lab_host NAME: another computer, with its own network and name but the same files.
lab_host() {
  unshare -n -u sleep infinity </dev/null >/dev/null 2>&1 &
  echo $! > "$_LAB/hosts/$1"
  sleep 0.05
  lab_on "$1" hostname "$1"
  lab_on "$1" ip link set lo up
}

_lab_pid() { cat "$_LAB/hosts/$1"; }

# lab_on NAME COMMAND...: run something on that computer.
lab_on() {
  local name=$1
  shift
  nsenter -t "$(_lab_pid "$name")" -n -u "$@"
}

_lab_in() {
  local name=$1
  shift
  if [ "$name" = laptop ]; then "$@"; else lab_on "$name" "$@"; fi
}

# lab_wire A ADDRESS B ADDRESS: join two computers. "laptop" means the learner's own shell.
lab_wire() {
  local a=$1 a_ip=$2 b=$3 b_ip=$4
  ip link add wire-a type veth peer name wire-b
  _lab_give wire-a "$a" "to-$b" "$a_ip"
  _lab_give wire-b "$b" "to-$a" "$b_ip"
}

_lab_give() {
  local link=$1 host=$2 name=$3 address=$4
  if [ "$host" != laptop ]; then ip link set "$link" netns "$(_lab_pid "$host")"; fi
  _lab_in "$host" ip link set "$link" name "$name"
  _lab_in "$host" ip addr add "$address" dev "$name"
  _lab_in "$host" ip link set "$name" up
}

# lab_service HOST NAME COMMAND...: keep something running in the background, logging to a file.
lab_service() {
  local host=$1 name=$2
  shift 2
  _lab_in "$host" "$@" </dev/null >"$_LAB/logs/$name.log" 2>&1 &
}

# lab_unavailable MESSAGE: this system can't run this level. That isn't the level's fault, so it's
# reported differently from a boot script that fails, and tests skip rather than fail.
lab_unavailable() {
  echo "{unavailable}$1" >&2
  exit 1
}

# lab_need_nft: stop early if the kernel won't give this lab a firewall.
lab_need_nft() {
  if ! nft add table inet athena_probe 2>/dev/null; then
    lab_unavailable "This level needs the kernel's nf_tables firewall, and it couldn't be used \
here. On your own system, 'sudo modprobe nf_tables' loads it. Then play this level again."
  fi
  nft delete table inet athena_probe
}

# Runs a level's [setup].seed the first time its lab starts. Kept in the state folder, so coming
# back to a level doesn't do it a second time on top of what you've changed.
lab_seed_once() {
  [ -s {control}/seed ] || return 0
  [ -n "${ATHENA_STATE:-}" ] && [ -e "$ATHENA_STATE/seeded" ] && return 0
  . {control}/seed
  [ -z "${ATHENA_STATE:-}" ] || : > "$ATHENA_STATE/seeded"
}

# lab_wait_port HOST PORT: give a service a moment to be ready.
lab_wait_port() {
  local tries
  for tries in $(seq 50); do
    _lab_in "$1" ss -ltnH 2>/dev/null | grep -q ":$2 " && return 0
    sleep 0.1
  done
  echo "Nothing started listening on port $2 of $1." >&2
  return 1
}
"""

_HELPER = rf"""
exec 7<>{_CONTROL}/{IN} 6<>{_CONTROL}/{OUT}
printf 'ready\n' >&6
cd {sandbox.LAB_DIR}
while IFS= read -r line <&7; do
  id=${{line%% *}}
  command=$(printf '%s' "${{line#* }}" | base64 -d)
  ( eval "$command" ) >/tmp/lab/.reply 2>&1 </dev/null
  code=$?
  printf '%s %s %s\n' "$id" "$code" "$(head -c {MAX_OUTPUT} /tmp/lab/.reply | base64 -w0)" >&6
done
"""

_INIT = rf"""
mkdir -p /tmp/lab
ip link set lo up 2>/dev/null
if ! bash -eu -c '. {_CONTROL}/netlib; cd {sandbox.LAB_DIR}; . {_CONTROL}/boot; lab_seed_once' \
    </dev/null >/tmp/lab/boot.log 2>&1; then
  if grep -q '{UNAVAILABLE}' /tmp/lab/boot.log; then
    if [ "$1" = batch ]; then
      grep '{UNAVAILABLE}' /tmp/lab/boot.log >&2
    else
      sed -n 's/^{UNAVAILABLE}//p' /tmp/lab/boot.log >&2
    fi
    exit 4
  fi
  echo "This level's lab couldn't start. Here's what it said:" >&2
  tail -n 5 /tmp/lab/boot.log >&2
  exit 3
fi
if [ "$1" = batch ]; then
  exec bash {_CONTROL}/helper
fi
bash {_CONTROL}/helper </dev/null >/dev/null 2>&1 &
exec bash --noprofile --rcfile {_CONTROL}/rc -i
"""


class NetlabError(Exception):
    """A level's lab couldn't start."""


class LabUnavailable(NetlabError):
    """This system can't run this level. The level itself is fine."""


@functools.cache
def available() -> bool:
    """Whether this system allows a user namespace inside the sandbox.

    Some systems, including recent Ubuntu by default, restrict this. Tried once, in a lab with no
    files of yours in it.
    """
    if not sandbox.available() or shutil.which("unshare", path=LAB_PATH) is None:
        return False
    if shutil.which("ip", path=LAB_PATH) is None:
        return False
    arguments = [*sandbox._system_binds(), "--proc", "/proc", "--dev", "/dev"]
    command = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", *arguments]
    command += [*UNSHARE, "ip", "link", "add", "probe0", "type", "veth", "peer", "name", "probe1"]
    try:
        done = subprocess.run(command, capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _library(level: Level) -> str:
    text = _NETLIB.replace("{unavailable}", UNAVAILABLE).replace("{control}", _CONTROL)
    return text + {"container": containers.LIBRARY, "cluster": cluster.LIBRARY}.get(
        level.backend, ""
    )


def prepare(control: Path, level: Level, rc_text: str) -> Path:
    """Write what a lab needs to start. Only Athena writes here, and the lab sees it read-only."""
    if control.exists():
        shutil.rmtree(control)
    control.mkdir(mode=0o700, parents=True)
    write_identity(control)
    (control / "rc").write_text(rc_text, encoding="utf-8")
    if level.backend == "container":
        containers.write_tools(control)
    if level.is_live:
        for name, text in (
            ("netlib", _library(level)),
            ("helper", _HELPER),
            ("init", _INIT),
            ("boot", f"{level.boot}\ncluster_up\n" if level.backend == "cluster" else level.boot),
            ("seed", level.seed),
        ):
            (control / name).write_text(text, encoding="utf-8")
        os.mkfifo(control / IN, 0o600)
        os.mkfifo(control / OUT, 0o600)
    return control


def write_identity(control: Path) -> None:
    """One plain user in the lab, so nothing shows the real username or other accounts."""
    uid, gid = os.getuid(), os.getgid()
    (control / "passwd").write_text(f"learner:x:{uid}:{gid}::/lab:/bin/bash\n", encoding="utf-8")
    (control / "group").write_text(f"learner:x:{gid}:\n", encoding="utf-8")


def prefix(level: Level) -> list[str]:
    """Only netlab needs a nested namespace. The others can run where that's not allowed."""
    return UNSHARE if level.backend == "netlab" else []


def lab_command(level: Level) -> list[str]:
    """What runs inside the sandbox for a shell in a level with a running lab."""
    return [*prefix(level), "bash", f"{_CONTROL}/init", "shell"]


class Channel:
    """Athena's end of the helper's two pipes."""

    def __init__(self, control: Path) -> None:
        # Holding both ends open means opening them can't block, and a dead helper can't either.
        self._in = os.open(control / IN, os.O_RDWR | os.O_NONBLOCK)
        self._out = os.open(control / OUT, os.O_RDWR | os.O_NONBLOCK)
        self._number = 0
        self._buffer = b""
        self.broken = False

    def close(self) -> None:
        for descriptor in (self._in, self._out):
            os.close(descriptor)

    def _lines(self, until: float):
        while True:
            *lines, self._buffer = self._buffer.split(b"\n")
            yield from lines
            left = until - time.monotonic()
            if left <= 0 or not select.select([self._out], [], [], left)[0]:
                return
            self._buffer += os.read(self._out, 1 << 20)

    def wait_ready(self, process: subprocess.Popen, seconds: float = START_SECONDS) -> bool:
        """Wait for the helper, but not for one that can no longer come."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if any(line == b"ready" for line in self._lines(time.monotonic() + 0.05)):
                return True
            if process.poll() is not None:
                return False
        return False

    def call(self, argv: list[str], timeout: int = DEFAULT_CALL_SECONDS) -> sandbox.RunResult:
        """Run something in the lab. If the helper doesn't answer, the check simply doesn't pass."""
        self._number += 1
        command = shlex.join(["timeout", "-k", "1", str(timeout), *argv])
        encoded = base64.b64encode(command.encode()).decode()
        try:
            os.write(self._in, f"{self._number} {encoded}\n".encode())
        except OSError:
            self.broken = True
            return sandbox.RunResult("", None, False, False)
        wanted = str(self._number).encode()
        # Once it's stopped answering, don't hold up every prompt waiting for it again.
        wait = 0.3 if self.broken else timeout + 2
        for line in self._lines(time.monotonic() + wait):
            parts = line.split(b" ")
            if len(parts) >= 2 and parts[0] == wanted:
                self.broken = False
                data = base64.b64decode(parts[2]) if len(parts) > 2 else b""
                text = data.decode("utf-8", "replace")
                return sandbox.RunResult(text, int(parts[1]), False, len(data) >= MAX_OUTPUT)
        self.broken = True
        return sandbox.RunResult("", None, True, False)


class World:
    """A running lab with no terminal, for `games verify` and tests."""

    def __init__(
        self, lab: Path, control: Path, level: Level, options: dict, start_seconds: float = 0
    ) -> None:
        self.lab = lab
        self.control = control
        self.level = level
        self.options = options
        self.start_seconds = start_seconds or START_SECONDS
        self.channel: Channel | None = None
        self.process: subprocess.Popen | None = None

    def start(self) -> None:
        self.channel = Channel(self.control)
        scope = sandbox.lab_scope(**cluster.scope_options(self.level))
        arguments = sandbox.lab_arguments(self.lab, self.control, **self.options)
        limits = sandbox.lab_limits(**cluster.limit_options(self.level, bool(scope)))
        inner = [*prefix(self.level), "bash", f"{_CONTROL}/init", "batch"]
        self.process = subprocess.Popen(
            [*scope, *arguments, *limits, *inner],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        if not self.channel.wait_ready(self.process, self.start_seconds):
            said = self._start_output()
            self.stop()
            if UNAVAILABLE in said:
                raise LabUnavailable(said.split(UNAVAILABLE, 1)[1].strip().splitlines()[0])
            raise NetlabError(f"This level's lab didn't start. {said[-300:]}".strip())

    def _start_output(self) -> str:
        """What a lab that stopped during start-up said. Only asked for once it has stopped."""
        assert self.process is not None and self.process.stdout is not None
        if self.process.poll() is None:
            return ""
        return self.process.stdout.read().decode("utf-8", "replace")

    def call(self, argv: list[str], timeout: int = DEFAULT_CALL_SECONDS) -> sandbox.RunResult:
        assert self.channel is not None
        return self.channel.call(argv, timeout)

    def stop(self) -> None:
        if self.process is not None:
            self.process.kill()
            self.process.communicate()
            self.process = None
        if self.channel is not None:
            self.channel.close()
            self.channel = None
