"""What each `athena fleet` command does."""

import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from athena import __version__
from athena.core import git_sync, parsing, parts, settings
from athena.domains.fleet import projection, store, topology
from athena.safety import probe

BRANCH = "refs/heads/fleet-state"
SEEN = "refs/athena/fleet-state"
TRIES = 4
MAX_INBOX_BYTES = 48 * 1024
MAX_INBOX_FILES = 200
UNIT = "athena-fleet"
_TREE_ROW = re.compile(r"100644 blob ([0-9a-f]{40,64})\tfleet/([A-Za-z0-9]{4,40})\.json")
_IDENTITY = {
    f"GIT_{who}_{what}": value
    for who in ("AUTHOR", "COMMITTER")
    for what, value in (("NAME", "athena"), ("EMAIL", "athena@localhost"))
}


class FleetError(ValueError):
    """Why a command couldn't be done, in words for a person."""


def tailscale_status() -> probe.ProbeResult:
    return probe.run(("tailscale", "status", "--json"), 10)


def _tailnet() -> tuple[str, dict]:
    """Tailscale's raw answer, kept in memory only, and your machines in it."""
    result = tailscale_status()
    return result.stdout, topology.read(result.stdout, result.failure, store.enrolled())


def _need_tailnet() -> tuple[str, dict]:
    raw, found = _tailnet()
    if found["mode"] == "solo":
        raise FleetError(f"{topology.SOLO[found['reason']]}, so there are no other machines.")
    return raw, found


def find(nodes: list[dict], wanted: str) -> dict:
    """A machine by its id, or by its name when only one has it."""
    matches = [node for node in nodes if node["id"] == wanted] or [
        node for node in nodes if node["name"].casefold() == wanted.casefold()
    ]
    if len(matches) != 1:
        raise FleetError("No single machine of yours has that id or name. See: athena fleet status")
    return matches[0]


def enroll(wanted: str) -> dict:
    """Let Athena connect to a machine. An id that isn't yours has to be given in full."""
    raw, found = _need_tailnet()
    if topology.NODE_ID.fullmatch(wanted) and not any(n["id"] == wanted for n in found["nodes"]):
        # Something shared with you, or a tagged server: it's shown once you name its exact id.
        found = topology.read(raw, "", {*store.enrolled(), wanted})
    node = find(found["nodes"], wanted)
    if node["self"]:
        raise FleetError("That's this machine. It needs no enrolling.")
    store.set_enrolled({*store.enrolled(), node["id"]})
    return node


def unenroll(wanted: str) -> str:
    """Works by id when Tailscale is off or the machine is gone."""
    known = store.enrolled()
    if wanted not in known:
        wanted = find(_need_tailnet()[1]["nodes"], wanted)["id"]
    store.set_enrolled(known - {wanted})
    return wanted


# ---- Check-ins: one small file per machine, on a branch of a Git repository on your tailnet


def check_remote(url: str) -> str:
    """The address, if it's a bare repository here or on an enrolled machine. Never elsewhere."""
    url = git_sync.validate_remote_url(url)
    if os.path.isabs(os.path.expanduser(url)):
        path = os.path.realpath(os.path.expanduser(url))
        if not git_sync.is_local_bare_repo(path):
            raise FleetError("That folder isn't a bare Git repository. Make one: git init --bare")
        return path
    if url.startswith("ssh://"):
        host = urlsplit(url).hostname or ""
    elif "://" not in url and ":" in url.split("/", 1)[0]:
        host = url.split(":", 1)[0].rpartition("@")[2]
    else:
        raise FleetError("Give a folder, or an SSH address like you@server:fleet.git")
    raw, _found = _need_tailnet()
    node_id = topology.node_for_host(raw, host, store.enrolled())
    own = topology.node_for_host(raw, host, set()) if node_id else None
    if node_id is None:
        raise FleetError(
            "Check-ins only go to a machine of yours on your tailnet, and that isn't one."
        )
    if node_id not in store.enrolled() and not _is_self(_found, own):
        raise FleetError(f"Enroll that machine first: athena fleet enroll {node_id}")
    return url


def _is_self(found: dict, node_id: str | None) -> bool:
    return any(node["self"] and node["id"] == node_id for node in found["nodes"])


def _git(*args: str, env: dict | None = None, timeout: int = 30):
    return git_sync.run_git(
        store.repo_dir(), list(args), allow_file_protocol=True, env=env, timeout=timeout
    )


def _must(*args: str, env: dict | None = None) -> str:
    done = _git(*args, env=env)
    if done.returncode != 0:
        raise FleetError(f"git {args[0]} failed: {done.stderr.strip()[-300:]}")
    return done.stdout.strip()


def _open_repo() -> None:
    folder = store.repo_dir()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    if not (folder / "HEAD").is_file():
        _must("init", "-q", "--bare")


def _fetch(url: str) -> str:
    """Get the newest check-ins. Returns the commit they're in, or "" if there are none yet."""
    done = _git("fetch", "-q", "--no-tags", url, f"+{BRANCH}:{SEEN}", timeout=60)
    if done.returncode == 0:
        return _must("rev-parse", "--verify", SEEN)
    if "couldn't find remote ref" in done.stderr:
        _git("update-ref", "-d", SEEN)
        return ""
    raise FleetError(f"Couldn't get the check-ins: {done.stderr.strip()[-300:]}")


def _blobs() -> dict[str, str]:
    """Each machine's file in the newest check-ins. Anything else there is ignored."""
    if not store.repo_dir().is_dir():
        return {}
    done = _git("ls-tree", "-r", SEEN)
    rows = done.stdout.splitlines()[: topology.MAX_NODES] if done.returncode == 0 else []
    return {match[2]: match[1] for row in rows if (match := _TREE_ROW.fullmatch(row))}


def checkins(now: int) -> tuple[dict[str, dict], list[str]]:
    """The check-ins that are well formed, and the ids of those that aren't."""
    found, rejected = {}, []
    for node_id, blob in _blobs().items():
        size = _git("cat-file", "-s", blob).stdout.strip()
        small = size.isdigit() and int(size) <= projection.MAX_BYTES
        data = _git("cat-file", "blob", blob).stdout.encode() if small else b""
        parsed = projection.parse(data, node_id, now) if data else None
        if parsed:
            found[node_id] = parsed
        else:
            rejected.append(node_id)
    return found, sorted(rejected)


def snapshot(refresh: bool = False) -> dict:
    """What `judge` reads. It only contacts another machine with `refresh`."""
    now = int(time.time())
    found = _tailnet()[1]
    if refresh:
        url = store.remote()
        if not url:
            raise FleetError("Nowhere to get check-ins from. First: athena fleet publish --remote")
        url = check_remote(url)
        _open_repo()
        _fetch(url)
    seen, rejected = checkins(now)
    if found["mode"] == "solo":
        seen = {}
    own = next((node["id"] for node in found["nodes"] if node["self"]), None)
    if own:
        seen[own] = projection.build(own, now, projection.collect(__version__))
    return {**found, "checkins": seen, "rejected": rejected, "now": now}


def publish(remote: str | None = None) -> dict:
    """Put this machine's check-in beside the others, as one commit with no history."""
    url = check_remote(remote or store.remote() or _no_remote())
    nodes = _need_tailnet()[1]["nodes"]
    own = next(node["id"] for node in nodes if node["self"])
    report = projection.build(own, int(time.time()), projection.collect(__version__))
    _open_repo()
    file = store.repo_dir() / "athena-checkin.json"
    file.write_bytes(projection.render(report))
    blob = _must("hash-object", "-w", "--no-filters", str(file))
    for attempt in range(TRIES):
        seen = _fetch(url)
        rows = {**_blobs(), own: blob}
        index = {**_IDENTITY, "GIT_INDEX_FILE": str(store.repo_dir() / f"index-{os.getpid()}")}
        try:
            _must("read-tree", "--empty", env=index)
            for node_id, item in sorted(rows.items()):
                _must(
                    *("update-index", "--add", "--cacheinfo"),
                    f"100644,{item},fleet/{node_id}.json",
                    env=index,
                )
            tree = _must("write-tree", env=index)
        finally:
            Path(index["GIT_INDEX_FILE"]).unlink(missing_ok=True)
        commit = _must("commit-tree", tree, "-m", "athena fleet check-in", env=index)
        # Only replaces exactly what was just read, so two machines can't undo each other.
        pushed = _git(
            *("push", "-q", f"--force-with-lease={BRANCH}:{seen}", url, f"{commit}:{BRANCH}"),
            timeout=60,
        )
        if pushed.returncode == 0:
            _must("update-ref", SEEN, commit)
            if url != store.remote():
                store.set_remote(url)
            return {"node_id": own, "machines": len(rows), "sent": report}
        if "stale info" not in pushed.stderr and "rejected" not in pushed.stderr:
            break
        time.sleep(0.2 * (attempt + 1))
    raise FleetError(f"Couldn't send the check-in: {pushed.stderr.strip()[-300:]}")


def _no_remote() -> str:
    raise FleetError(
        "Say where check-ins go once, a bare Git repository on a machine of yours: "
        "athena fleet publish --remote you@server:fleet.git"
    )


# ---- The timer


SERVICE = """\
[Unit]
Description=Athena: tell your other machines how this one is doing
ConditionPathExists={python}

[Service]
Type=oneshot
ExecStart={python} -m athena.fast_cli fleet publish
Nice=19
IOSchedulingClass=idle
MemoryMax=192M
TimeoutStartSec=180s
NoNewPrivileges=yes
"""
TIMER = """\
[Unit]
Description=Athena: send a check-in about every six hours

[Timer]
OnStartupSec=5min
OnUnitActiveSec=6h
AccuracySec=30min

[Install]
WantedBy=timers.target
"""


def _unit_files() -> dict[Path, str]:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    folder = Path(base) / "systemd" / "user"
    return {
        folder / f"{UNIT}.service": SERVICE.format(python=sys.executable.replace("%", "%%")),
        folder / f"{UNIT}.timer": TIMER,
    }


def _systemctl(*arguments: str) -> bool:
    if not shutil.which("systemctl"):
        raise FleetError("This needs systemd, which this system doesn't have.")
    done = subprocess.run(
        ["systemctl", "--user", *arguments], capture_output=True, check=False, timeout=30
    )
    return done.returncode == 0


def timer_state() -> dict:
    enabled = bool(shutil.which("systemctl")) and _systemctl(
        "is-enabled", "--quiet", f"{UNIT}.timer"
    )
    return {"enabled": enabled, "remote_set": bool(store.remote())}


def timer_on() -> None:
    if not store.remote():
        _no_remote()
    for file, text in _unit_files().items():
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
    _systemctl("daemon-reload")
    if not _systemctl("enable", "--now", f"{UNIT}.timer"):
        raise FleetError("systemd couldn't start it. See: systemctl --user status athena-fleet")


def timer_off() -> None:
    _systemctl("disable", "--now", f"{UNIT}.timer")
    for file in _unit_files():
        file.unlink(missing_ok=True)
    _systemctl("daemon-reload")


# ---- Files sent with Taildrop


def _private(folder: Path) -> Path:
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.is_symlink() or folder.stat().st_uid != os.getuid():
        raise FleetError(f"{folder} isn't a folder of yours.")
    os.chmod(folder, 0o700)
    return folder


def _may_receive() -> bool:
    """Whether Tailscale lets this account take files. Nothing else in its settings is kept."""
    prefs = parsing.json_or(probe.run(("tailscale", "debug", "prefs"), 10).stdout, {})
    operator = prefs.get("OperatorUser") if isinstance(prefs, dict) else None
    import pwd

    return os.getuid() == 0 or (bool(operator) and operator == pwd.getpwuid(os.getuid()).pw_name)


def _read_note(folder: int, name: str) -> tuple[str | None, str]:
    """A received file's text, or why it was left alone. Links are never followed."""
    try:
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    except OSError:
        return None, "it isn't an ordinary file"
    with os.fdopen(handle, "rb") as opened:
        info = os.fstat(opened.fileno())
        if not stat.S_ISREG(info.st_mode):
            return None, "it isn't an ordinary file"
        data = opened.read(MAX_INBOX_BYTES + 1)
    if len(data) > MAX_INBOX_BYTES:
        return None, f"it's over {MAX_INBOX_BYTES // 1024} KB"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, "it isn't text"
    return (text, "") if text.strip() and "\0" not in text else (None, "it has no text")


def taildrop() -> dict:
    """Take the files waiting in Taildrop, and keep the text ones as unverified inbox notes."""
    _need_tailnet()
    if not _may_receive():
        raise FleetError(
            "Tailscale only gives files to root or its operator. To be that, run once: "
            "sudo tailscale set --operator=$USER"
        )
    incoming, done = _private(store.incoming_dir()), _private(store.done_dir())
    received = subprocess.run(
        ["tailscale", "file", "get", "--conflict=rename", str(incoming)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        timeout=300,
    )
    library = parts.provider("inbox")
    saved, left = [], []
    folder = os.open(incoming, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in sorted(os.listdir(folder))[:MAX_INBOX_FILES]:
            text, why = _read_note(folder, name)
            if text is None or library is None:
                left.append({"file": name, "why": why or "the library part isn't installed"})
                continue
            title = " ".join(f"Received: {name}".split())[:200]
            try:
                entry = library.record("inbox", title, body=text, force=True, created_by="taildrop")
            except ValueError as exc:
                left.append({"file": name, "why": str(exc)})
                continue
            os.replace(incoming / name, done / f"{entry['id']}")
            saved.append({"file": name, "id": entry["id"]})
    finally:
        os.close(folder)
    if received.returncode != 0 and not saved:
        raise FleetError(f"Tailscale couldn't get files: {received.stderr.strip()[-300:]}")
    return {"saved": saved, "left": left, "folder": str(incoming)}


def events_file() -> Path:
    from athena.core import agent_output

    return settings.state_dir() / agent_output.LOG_NAME
