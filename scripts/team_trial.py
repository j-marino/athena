"""Does a team's hub hold up over real SSH? Races, guests who try more, and a hub that goes away.

It copies this checkout to a temporary folder on the hub, and starts a second, unprivileged sshd
there on the loopback address only, with its own keys. The machine's own sshd, its keys and its
boards aren't touched, and the folder is deleted at the end.

    uv run python scripts/team_trial.py                 with this machine as the hub
    uv run python scripts/team_trial.py user@machine    with another machine as the hub
"""

import io
import json
import os
import shlex
import shutil
import socket
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TASKS, RACERS = 20, 40
SETUP = r"""
set -e
here=$(mktemp -d /tmp/athena-team-XXXXXX)
tar -x -C "$here"
mkdir -p "$here/project/.git"
ssh-keygen -q -t ed25519 -N "" -f "$here/host"
cat > "$here/athena" <<END
#!/bin/sh
export XDG_CONFIG_HOME=$here/c XDG_DATA_HOME=$here/d XDG_STATE_HOME=$here/s PYTHONPATH=$here/lib
exec python3 -c 'import sys; from athena.fast_cli import main; sys.exit(main())' "\$@"
END
chmod 700 "$here/athena"
cat > "$here/sshd_config" <<END
ListenAddress 127.0.0.1:PORT
HostKey $here/host
AuthorizedKeysFile $here/keys
PidFile $here/pid
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
MaxStartups 100
Subsystem sftp internal-sftp
END
echo "$here"
"""
# What a person does with `team start` and `team invite`, which ask at a terminal.
OWNER = r"""
import getpass, json, os, sys
from pathlib import Path
from athena.core import board
from athena.domains.fleet import team
from athena.tools.team import hub
here = Path(sys.argv[1]); asked = json.loads(sys.argv[3])
if sys.argv[2] == "invite":
    project = board.project(here / "project")
    known = board.teams().get(str(project))
    project_id = known["id"] if known else hub.start(project)
    made = {n: team.invite_text(hub.invite(project_id, n, key, "1h", host="127.0.0.1",
        port=asked["port"], user=getpass.getuser(), hostkey=(here / "host.pub").read_text(),
        keys=here / "keys", program=str(here / "athena"))) for n, key in asked["keys"].items()}
    shared = hub.hub_board(project_id)
    for n in range(asked["tasks"]):
        shared.add(f"Task {n + 1}", who="owner")
    print(json.dumps(made))
else:
    project_id = board.teams()[str(board.project(here / "project"))]["id"]
    print(json.dumps(hub.remove(project_id, asked["name"], here / "keys")))
"""


class Trial:
    def __init__(self, machine: str, folder: Path) -> None:
        self.machine, self.folder, self.failed = machine, folder, []
        self.lib, self.tunnel, self.server = folder / "lib", None, None
        skip = shutil.ignore_patterns("__pycache__")
        for part in ("src", "packages/fleet/src"):
            shutil.copytree(ROOT / part, self.lib, dirs_exist_ok=True, ignore=skip)
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        packed = io.BytesIO()
        with tarfile.open(fileobj=packed, mode="w") as archive:
            archive.add(self.lib, "lib")
        setup = SETUP.replace("PORT", str(self.port))
        self.here = self.on_hub(setup, packed.getvalue()).strip()

    def on_hub(self, script: str, data: bytes = b"") -> str:
        argv = ["ssh", self.machine, script] if self.machine else ["sh", "-c", script]
        done = subprocess.run(argv, input=data, capture_output=True, timeout=120, check=False)
        if done.returncode:
            raise SystemExit(f"The hub couldn't be set up: {done.stderr.decode()[-600:]}")
        return done.stdout.decode()

    def owner(self, action: str, **asked) -> object:
        env = (
            f"XDG_CONFIG_HOME={self.here}/c XDG_DATA_HOME={self.here}/d PYTHONPATH={self.here}/lib"
        )
        words = " ".join(map(shlex.quote, (OWNER, self.here, action, json.dumps(asked))))
        return json.loads(self.on_hub(f"{env} XDG_STATE_HOME={self.here}/s python3 -c {words}"))

    def up(self) -> None:
        """Start the second sshd, and a way to it. It ends with the connection."""
        serve = f"exec /usr/sbin/sshd -D -e -f {self.here}/sshd_config"
        if self.machine:
            way = f"127.0.0.1:{self.port}:127.0.0.1:{self.port}"
            # The pseudo-terminal makes sshd stop when this connection does.
            argv = ["ssh", "-tt", "-o", "ExitOnForwardFailure=yes", "-L", way, self.machine, serve]
        else:
            argv = ["sh", "-c", serve]
        quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        self.server = subprocess.Popen(argv, stdin=subprocess.PIPE, **quiet)
        for _try in range(100):
            time.sleep(0.1)
            try:
                with socket.create_connection(("127.0.0.1", self.port), 1) as found:
                    found.settimeout(2)
                    if found.recv(4).startswith(b"SSH-"):
                        return
            except OSError:
                continue
        raise SystemExit("The second sshd never answered.")

    def down(self) -> None:
        self.server.terminate()
        self.server.wait(10)
        self.on_hub(f"kill $(cat {self.here}/pid) 2>/dev/null; rm -f {self.here}/pid")
        time.sleep(0.3)

    def run(self, who: str, *words: str, code: str = "") -> subprocess.CompletedProcess:
        home = self.folder / who
        (home / "project" / ".git").mkdir(parents=True, exist_ok=True)
        env = {"PATH": os.environ["PATH"], "HOME": str(home), "PYTHONPATH": str(self.lib)}
        code = code or "import sys; from athena.fast_cli import main; sys.exit(main())"
        return subprocess.run(
            [sys.executable, "-c", code, *words],
            cwd=home / "project",
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )

    def ssh(self, who: str, *words: str) -> subprocess.CompletedProcess:
        """Plain ssh with a guest's key, as someone trying their luck would."""
        config = self.folder / who / ".config" / "athena" / "team"
        known = next(config.glob("*.known_hosts"))
        options = ("-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={known}")
        account = self.user
        argv = [
            "-F",
            "/dev/null",
            "-i",
            str(config / "id_ed25519"),
            *options,
            "-o",
            "BatchMode=yes",
        ]
        if words[0] == "sftp":
            argv = ["sftp", *argv, "-P", str(self.port), f"{account}@127.0.0.1:/etc/hostname"]
            argv.append(str(self.folder / "stolen"))
        else:
            argv = [
                "ssh",
                *argv,
                "-p",
                str(self.port),
                *words[1:],
                f"{account}@127.0.0.1",
                *words[:1],
            ]
        return subprocess.run(
            [word for word in argv if word], capture_output=True, text=True, timeout=30, check=False
        )

    def check(self, what: str, passed: bool, said: object = "") -> None:
        print(f"{'ok  ' if passed else 'FAIL'} {what}" + (f": {said}" if said != "" else ""))
        if not passed:
            self.failed.append(what)

    def all(self) -> None:
        keys = {}
        for who in ("sam", "kim"):
            made = self.run(who, "team", "key", "--json")
            keys[who] = json.loads(made.stdout)["data"]["public_key"]
        # Sam also has a second key, as someone with two machines might: both may join.
        extra = self.folder / "sam-extra"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(extra)],
            capture_output=True,
            check=True,
        )
        keys["sam"] = [keys["sam"], extra.with_suffix(".pub").read_text().strip()]
        invites = self.owner("invite", port=self.port, keys=keys, tasks=TASKS)
        self.user = invites["sam"].split("user=")[1].split()[0]
        self.up()
        join = (
            "import sys; from athena.core import board; from athena.domains.fleet import team\n"
            "from athena.tools.team import remote\n"
            "print(len(remote.join(board.project(), team.read_invite(sys.argv[1]))))"
        )
        for who, invite in invites.items():
            done = self.run(who, invite, code=join)
            good = done.stdout.strip() == str(TASKS)
            self.check(f"{who} joins, and gets no shell", good, done.stderr.strip()[-300:])
        if self.failed:
            return

        times = []

        def claim(number: int):
            began = time.monotonic()
            done = self.run(("sam", "kim")[number % 2], "agent", "task", "next", "--json")
            times.append(time.monotonic() - began)
            said = json.loads(done.stdout)
            return said["data"][0]["id"] if done.returncode == 0 else said["errors"][0]

        with ThreadPoolExecutor(RACERS) as pool:
            found = list(pool.map(claim, range(RACERS)))
        won = [name for name in found if name.startswith("t") and name[1:].isdigit()]
        lost = [name for name in found if name not in won]
        fair = len(won) == len(set(won)) == TASKS and all("No task is ready" in x for x in lost)
        self.check(
            f"{RACERS} claims race for {TASKS} tasks", fair, f"{len(set(won))} won once each"
        )
        times.clear()
        for number in range(5):
            claim(number)
        self.check("one claim at a time", True, f"{statistics.median(times):.2f} s each")

        again = (
            "import json; from athena.core import board; b = board.open_board()\n"
            "a = [b.add('Twice', request='a' * 32).id for _ in range(3)]\n"
            "print(json.dumps([a, len(b.tasks())]))"
        )
        said = json.loads(self.run("sam", code=again).stdout)
        self.check("a repeated request adds one task", said == [["t21"] * 3, 21], said)
        lie = (
            "import json; from athena.core import board; from athena.tools.team import remote\n"
            "b = board.open_board(); e = b.entry | {'name': 'sam'}\n"
            "t = {'action': 'add', 'request': 'b' * 32, 'title': 'x', 'as': 'sam', 'who': 'sam'}\n"
            "print(json.loads(remote.ask(e, json.dumps(t))[1])['tasks'][-1]['added_by'])"
        )
        said = self.run("kim", code=lie).stdout.strip()
        self.check("kim can't act as sam", said == "kim", f"added by {said}")
        theirs = next(n for n, name in enumerate(found) if n % 2 == 0 and name in won)
        done = self.run("kim", "agent", "task", "done", found[theirs], "--json")
        self.check("kim can't finish sam's task", done.returncode == 1)

        done = self.ssh("sam", "id")
        self.check("no command", done.returncode != 0 and "uid=" not in done.stdout)
        done = self.ssh("sam", "", "-tt")
        self.check("no terminal", "PTY allocation request failed" in done.stderr)
        done = self.ssh("sam", "sftp")
        self.check("no file copy", done.returncode != 0 and not (self.folder / "stolen").exists())
        done = self.ssh("sam", "", "-o", "ExitOnForwardFailure=yes", "-R", "0:127.0.0.1:22")
        self.check("no forwarding back", "forwarding failed" in done.stderr)
        done = self.ssh("sam", "", "-W", "127.0.0.1:22")
        self.check("no forwarding on", "SSH-" not in done.stdout and done.returncode != 0)

        self.down()
        done = self.run("sam", "agent", "task", "next", "--json")
        self.check("hub away: a claim is refused", "didn't answer" in done.stdout)
        done = self.run("sam", "agent", "task", "note", "t1", "while away", "--format", "agent")
        self.check("hub away: a note waits", done.returncode == 0 and "queued" in done.stdout)
        self.up()
        done = self.run("sam", "agent", "task", "show", "t1", "--json")
        self.check("hub back: the note arrives", "while away" in done.stdout)

        lines = self.on_hub(f"grep -c athena-team: {self.here}/keys || true").strip()
        self.check("sam's two keys and kim's one are on the hub", lines == "3", lines)
        back = self.owner("remove", name="sam")
        mine = {name for n, name in enumerate(found) if n % 2 == 0 and name in won}
        self.check("removing sam gives back what they held", set(back) == mine, f"{len(back)}")
        left = self.on_hub(f"grep -c ':sam$' {self.here}/keys || true").strip()
        self.check("removing sam takes every one of their keys", left == "0", left)
        done = self.run("sam", "agent", "task", "list", "--json")
        self.check("sam's next call fails", done.returncode == 1, json.loads(done.stdout)["errors"])
        done = self.run("kim", "agent", "task", "list", "--json")
        self.check("kim still gets in", done.returncode == 0)

    def end(self) -> None:
        if self.server and self.server.poll() is None:
            self.down()
        if self.here.startswith("/tmp/athena-team-"):
            self.on_hub(f"rm -rf {shlex.quote(self.here)}")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="athena-team-") as folder:
        trial = Trial(sys.argv[1] if len(sys.argv) > 1 else "", Path(folder))
        try:
            trial.all()
        finally:
            trial.end()
    print("PASS" if not trial.failed else f"FAIL: {'; '.join(trial.failed)}")
    return int(bool(trial.failed))


if __name__ == "__main__":
    raise SystemExit(main())
