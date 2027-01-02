import subprocess
import sys
import threading
from pathlib import Path

import pytest

from athena.core import isolated, sandbox
from athena.tools.ctf.scan import ScanError, analyze_path


def test_findings_stream_back_from_another_process(tmp_path):
    (tmp_path / "a.txt").write_text("flag{isolated}")
    findings = list(isolated.stream(analyze_path, str(tmp_path), "", stop=threading.Event()))
    assert "flag{isolated}" in [finding.title for finding in findings]


def test_errors_are_raised_again_with_their_type(tmp_path):
    with pytest.raises(ScanError, match="Can't find"):
        list(isolated.stream(analyze_path, str(tmp_path / "missing"), "", stop=threading.Event()))


def test_stopping_ends_quietly(tmp_path):
    (tmp_path / "a.txt").write_text("flag{isolated}")
    stop = threading.Event()
    stop.set()
    list(isolated.stream(analyze_path, str(tmp_path), "", stop=stop))  # no error


def test_only_importable_functions_can_be_isolated():
    assert isolated.can_isolate(analyze_path)
    assert not isolated.can_isolate(lambda *_args: iter(()))


def test_the_worker_uses_no_pickle():
    """Reading pickle runs code, so it would let a compromised worker out of the sandbox."""
    assert "pickle" not in Path(isolated.__file__).read_text().replace("use pickle", "")


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        {"kind": "clue"},
        {"path": "", "kind": "nonsense", "category": "", "title": "", "detail": ""},
        {"path": 1, "kind": "clue", "category": "", "title": "", "detail": ""},
        {"path": "", "kind": "clue", "category": "", "title": "", "detail": "", "commands": "x"},
        {"path": "", "kind": "clue", "category": "", "title": "", "detail": "", "files": [1]},
    ],
)
def test_a_bad_finding_from_the_worker_is_refused(bad):
    with pytest.raises(isolated.IsolationError):
        isolated.finding_from(bad)


@pytest.mark.parametrize(
    "name",
    [
        "os:system",
        "builtins:Exception",
        "subprocess:Popen",
        "athena.core.parts:provider",
        7,
        "",
    ],
)
def test_a_worker_cannot_choose_what_gets_called_through_an_error(name):
    error = isolated.error_from(name, "hello")
    assert isinstance(error, isolated.IsolationError) and str(error) == "hello"


def test_a_worker_cannot_make_a_module_load_by_naming_it():
    isolated.error_from("athena.tools.never_loaded_module:Thing", "x")
    assert "athena.tools.never_loaded_module" not in sys.modules


needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")


def run_inside(target, code):
    prefix = sandbox.worker_prefix(target)
    return subprocess.run(
        [*prefix, sys.executable, "-c", code], capture_output=True, text=True, timeout=30
    )


@needs_sandbox
def test_the_worker_sees_its_target_but_not_your_other_files(tmp_path, monkeypatch):
    challenge = tmp_path / "challenge"
    challenge.mkdir()
    (challenge / "a.txt").write_text("challenge")
    secret = tmp_path / "secret.txt"
    secret.write_text("private")
    monkeypatch.chdir(challenge)
    code = f"import os; print(os.path.exists('a.txt'), os.path.exists({str(secret)!r}))"
    assert run_inside(challenge, code).stdout.split() == ["True", "False"]


@needs_sandbox
def test_the_worker_cannot_write_to_its_target_or_reach_the_network(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("x")
    monkeypatch.chdir(tmp_path)
    code = """
import socket
try:
    open("new.txt", "w")
    print("wrote")
except OSError:
    print("read-only")
try:
    socket.create_connection(("1.1.1.1", 53), 2)
    print("connected")
except OSError:
    print("no-network")
"""
    assert run_inside(tmp_path, code).stdout.split() == ["read-only", "no-network"]
    assert not (tmp_path / "new.txt").exists()


@needs_sandbox
def test_a_scan_in_the_sandbox_gives_the_same_result(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("flag{isolated}")
    monkeypatch.chdir(tmp_path)
    inside = list(isolated.stream(analyze_path, ".", "", stop=threading.Event()))
    outside = list(analyze_path(".", "", None))
    assert inside == outside


def test_without_a_sandbox_it_still_scans_and_warns(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("flag{isolated}")
    monkeypatch.setattr(sandbox, "worker_prefix", lambda target: None)
    found = list(isolated.stream(analyze_path, str(tmp_path), "", stop=threading.Event()))
    assert found[0].title == isolated.NO_SANDBOX_TITLE and found[0].kind == "warning"
    assert "flag{isolated}" in [finding.title for finding in found]


def test_a_python_reached_through_a_linked_folder_works_in_the_sandbox(tmp_path):
    """As uv lays its own out. Only the link is added, never the folder around it."""
    real, venv = tmp_path / "cpython-3.13.18", tmp_path / "venv"
    (real / "bin").mkdir(parents=True)
    (venv / "bin").mkdir(parents=True)
    (real / "bin" / "python3").write_text("")
    (tmp_path / "cpython-3.13").symlink_to(real)
    (venv / "bin" / "python").symlink_to(tmp_path / "cpython-3.13" / "bin" / "python3")
    program = str(venv / "bin" / "python")
    links = sandbox._python_links(program, [str(real), str(venv)])
    assert links == [(str(tmp_path / "cpython-3.13"), str(real))]
    assert sandbox._python_links("/usr/bin/python3", []) == []
