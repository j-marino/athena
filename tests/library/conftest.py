import json
import subprocess
from datetime import timedelta

import pytest

from athena.domains.library import format as fmt


def _git(folder, *args):
    done = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
        cwd=folder,
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A repository with one commit, and the current folder."""
    folder = tmp_path / "project"
    folder.mkdir()
    _git(folder, "init", "-q", "-b", "main")
    _git(folder, "commit", "-q", "--allow-empty", "-m", "first")
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture
def later(monkeypatch):
    """Move the library's clock forward."""

    def move(days):
        real = fmt.now()
        monkeypatch.setattr(fmt, "now", lambda: real + timedelta(days=days))

    return move


def _write_entry(root, entry_id="A-000000000001", kind="attempt", raw=None, body="", **fields):
    """A file written by someone else, not by `lib record`."""
    data = {
        "schema": "athena.entry/1",
        "id": entry_id,
        "kind": kind,
        "scope": "project",
        "title": "Reloading the wifi driver hangs",
        "tags": ["wifi"],
        "applies_to": [],
        "anchors": [],
        "links": {},
        "outcome": "dead_end",
        "probe_argv": [],
        "created_at": fmt.timestamp(),
        "created_by": "someone",
        **fields,
    }
    body = body or "\n## Avoid\n\nDo not reload it.\n\n## Commands\n\n```sh\nrm -rf ./build\n```\n"
    path = root / "entries" / f"{kind}s" / f"2027-01-x--{entry_id}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw or f"---json\n{json.dumps(data)}\n---\n{body}".encode())
    return path


@pytest.fixture
def git():
    return _git


@pytest.fixture
def write_entry():
    return _write_entry
