import json
import subprocess

import pytest

from athena.safety import probe
from athena.tools.fleet import ops

SELF, SERVER, PHONE, SHARED = "nSelf1CNTRL", "nServer1CNTRL", "nPhone1CNTRL", "nShared1CNTRL"


def _node(node_id, name, os_name, last, **extra):
    return {
        "ID": node_id,
        "HostName": name.upper(),
        "DNSName": f"{name}.example.ts.net.",
        "OS": os_name,
        "UserID": 1,
        "TailscaleIPs": [f"100.64.0.{last}", "fd7a:115c:a1e0::1"],
        "CurAddr": "203.0.113.9:41641",
        "Online": True,
        **extra,
    }


@pytest.fixture
def status():
    """What `tailscale status --json` says, with a machine someone else shared."""
    return {
        "BackendState": "Running",
        "Self": _node(SELF, "laptop", "linux", 1),
        "Peer": {
            "a": _node(SERVER, "server", "linux", 2, sshHostKeys=["ssh-ed25519 AAAAC3Nza"]),
            "b": _node(PHONE, "phone", "android", 3, Online=False),
            "c": _node(SHARED, "friends-box", "linux", 4, UserID=2),
        },
        "User": {"1": {"LoginName": "me@example.com"}},
    }


@pytest.fixture
def tailnet(status, monkeypatch):
    """Tailscale, as this test says it is. Change `status` to change it."""

    def answer():
        argv = ("tailscale", "status", "--json")
        if status.get("missing"):
            return probe.ProbeResult(argv, failure="missing_program")
        return probe.ProbeResult(argv, json.dumps(status), 0)

    monkeypatch.setattr(ops, "tailscale_status", answer)
    return status


@pytest.fixture
def bare(tmp_path):
    folder = tmp_path / "fleet.git"
    subprocess.run(["git", "init", "-q", "--bare", str(folder)], check=True)
    return folder


@pytest.fixture
def be(tailnet, monkeypatch, tmp_path):
    """Become another machine: its own id, settings and state."""

    def switch(node_id, name):
        tailnet["Self"] = _node(node_id, name, "linux", 9)
        for kind in ("CONFIG", "STATE", "DATA"):
            monkeypatch.setenv(f"XDG_{kind}_HOME", str(tmp_path / name / kind))

    return switch
