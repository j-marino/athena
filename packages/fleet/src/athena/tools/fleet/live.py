"""Reading one enrolled machine over SSH, when a person asks. Nothing it says is saved.

It connects to the address Tailscale gives for that exact machine, and only if its host key is one
Tailscale or your own known_hosts vouches for. What runs there is the linux part's fixed,
read-only script.
"""

import os
import re
import secrets
import selectors
import subprocess
import tempfile
import time
from collections.abc import Callable

from athena import __version__
from athena.contract import Report
from athena.core import parts
from athena.domains.fleet import store, topology
from athena.tools.fleet import ops

CONNECT_SECONDS = 8
TOTAL_SECONDS = 60
MAX_OUTPUT = 4 * 1024 * 1024
_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")


def arguments(address: str, user: str | None, known_hosts: str | None) -> list[str]:
    options = {
        "BatchMode": "yes",
        "StrictHostKeyChecking": "yes",
        "ConnectTimeout": str(CONNECT_SECONDS),
        "ConnectionAttempts": "1",
        "ServerAliveInterval": "5",
        "ServerAliveCountMax": "3",
        "ForwardAgent": "no",
        "ForwardX11": "no",
        "ClearAllForwardings": "yes",
        "PermitLocalCommand": "no",
        "UpdateHostKeys": "no",
        "ControlMaster": "no",
        "ControlPath": "none",
    }
    if known_hosts:
        options |= {"UserKnownHostsFile": known_hosts, "GlobalKnownHostsFile": "/dev/null"}
    flags = [word for name, value in options.items() for word in ("-o", f"{name}={value}")]
    return ["ssh", "-T", *flags, *(["-l", user] if user else []), "--", address, "sh -s"]


def _run(
    argv: list[str], script: str, seconds: float = TOTAL_SECONDS
) -> tuple[int | None, str, str]:
    """Exit code (None if it took too long or said too much), output and errors."""
    with tempfile.TemporaryFile() as source:
        source.write(script.encode())
        source.seek(0)
        child = subprocess.Popen(argv, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    output, errors = bytearray(), bytearray()
    deadline = time.monotonic() + seconds
    code = None
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ, output)
            selector.register(child.stderr, selectors.EVENT_READ, errors)
            while selector.get_map() and (left := deadline - time.monotonic()) > 0:
                for key, _events in selector.select(left):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    key.data.extend(chunk)
                if len(output) > MAX_OUTPUT or len(errors) > MAX_OUTPUT:
                    break
                # Tailscale's check mode waits for a browser, which nobody here can open.
                if b"additional check" in errors:
                    break
            else:
                if not selector.get_map():
                    code = child.wait(max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        pass
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        child.stdout.close()
        child.stderr.close()
    return code, output.decode("utf-8", "replace"), errors[-4096:].decode("utf-8", "replace")


def exchange(destination: list[str], command: str, text: str) -> tuple[int | None, str, str]:
    """Send text to a team's hub, and get its answer. For the team tool, through `team_ssh`.

    `destination` is that tool's options and address. Nothing in your own SSH settings applies, so
    what it connects to is only what the invite said and a person agreed to.
    """
    flags = arguments("", None, None)[2:-3]
    argv = ["ssh", "-F", "/dev/null", "-T", *flags, *destination, *([command] if command else [])]
    return _run(argv, text, 20)


def agent_keys() -> list[str]:
    """The public keys the SSH agent holds, as `ssh-add -L` lists them. For the team tool's join.

    It's asked for public keys only, with no prompt, and a fixed command. Nothing is private here.
    """
    if not os.environ.get("SSH_AUTH_SOCK"):
        return []
    try:
        done = subprocess.run(
            ["ssh-add", "-L"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    return done.stdout.splitlines()[:100]


def _why(code: int | None, errors: str, address: str) -> str:
    if "additional check" in errors:
        return (
            "Tailscale SSH wants you to sign in again for this machine. Connect to it once "
            f"yourself, then retry: ssh {address}"
        )
    if "host key" in errors.casefold():
        return (
            "Its SSH host key isn't one you've accepted, so Athena didn't connect. Connect once "
            f"yourself and check the key: ssh {address}"
        )
    if "permission denied" in errors.casefold():
        return "It refused your SSH key. Say which account to use with --user NAME."
    if code is None:
        return "It took too long to answer."
    return f"SSH didn't work: {errors.strip()[-300:] or f'exit code {code}'}"


def read(
    wanted: str,
    user: str | None = None,
    run: Callable[[list[str], str], tuple[int | None, str, str]] = _run,
) -> tuple[dict, Report]:
    """The machine, and its report."""
    judge = parts.provider("overview_remote")
    if judge is None:
        raise ops.FleetError(parts.not_installed_message("linux"))
    if user and not _USER.fullmatch(user):
        raise ops.FleetError("That isn't an account name.")
    enrolled = store.enrolled()
    status = ops.tailscale_status()
    found = topology.read(status.stdout, status.failure, enrolled)
    node = ops.find(found["nodes"], wanted)
    if node["self"]:
        raise ops.FleetError("That's this machine. Use: athena overview")
    if node["id"] not in enrolled:
        raise ops.FleetError(f"Enroll that machine first: athena fleet enroll {node['id']}")
    if node["os"] != "linux":
        raise ops.FleetError("Live checks are for Linux machines.")
    if not node["online"]:
        raise ops.FleetError("Tailscale says it's offline.")
    reach = topology.connection(status.stdout, node["id"], enrolled)
    if not reach:
        raise ops.FleetError("Tailscale gave no address for it.")
    address, marker = reach["address"], f"athena-{secrets.token_hex(16)}"
    with tempfile.TemporaryDirectory(prefix="athena-fleet-") as folder:
        known = None
        if reach["host_keys"]:
            known = os.path.join(folder, "known_hosts")
            with open(known, "w", encoding="utf-8") as opened:
                opened.writelines(f"{address} {key}\n" for key in reach["host_keys"])
        code, output, errors = run(arguments(address, user, known), judge.script(marker))
    target = f"{user}@{address}" if user else address
    report = judge.report(output, marker, __version__, target) if code == 0 else None
    if report is None:
        raise ops.FleetError(_why(code, errors, target))
    return node, report
