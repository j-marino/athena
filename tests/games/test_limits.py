"""A level can't hurt the machine: fork bombs, memory hogs and disk filling all stop."""

import os
import shutil
import time

import pytest

from athena.core import sandbox

# These fill the machine's process table, memory and disk on purpose, so they share one test worker
# and never run alongside each other (see tests/conftest.py).
pytestmark = [
    pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap"),
    pytest.mark.xdist_group("stress"),
]
TASKS_APPLY = sandbox._tasks_limit_is_per_sandbox()


def bash(tmp_path, script, **options):
    return sandbox.run_in_lab(tmp_path, ["bash", "-c", script], timeout=20, **options)


def processes_started(folder):
    """Start processes until something stops it. The shell can't report once it's at the limit."""
    script = "i=0; while :; do sleep 60 & i=$((i + 1)); echo $i > /lab/count; done"
    sandbox.run_in_lab(folder, ["bash", "-c", script], timeout=4)
    return int((folder / "count").read_text())


@pytest.fixture
def no_cgroup(monkeypatch):
    """The fallback path, whatever this machine has."""
    monkeypatch.setattr(sandbox, "lab_scope", lambda: [])


@pytest.mark.parametrize("read_only", [False, True])
def test_limits_are_set_for_writing_and_for_checks(tmp_path, no_cgroup, read_only):
    done = bash(tmp_path, "ulimit -c; ulimit -f; ulimit -v; ulimit -u", read_only=read_only)
    core, size, memory, tasks = done.output.split()
    assert core == "0" and size == str(sandbox.MAX_FILE_KB)
    assert memory == str(sandbox.LAB_MEMORY_KB)
    if TASKS_APPLY:
        assert tasks == str(sandbox.LAB_TASKS)


@pytest.mark.skipif(not TASKS_APPLY, reason="this kernel counts all your processes")
def test_the_task_limit_counts_only_the_sandbox(tmp_path, no_cgroup):
    """Without this, a busy desktop would stop a lab from starting anything."""
    done = bash(tmp_path, "ulimit -u 8; /bin/true && echo started")
    assert "started" in done.output


@pytest.mark.skipif(not TASKS_APPLY, reason="this kernel counts all your processes")
def test_starting_too_many_processes_stops_at_the_limit(tmp_path, no_cgroup):
    assert 0 < processes_started(tmp_path) <= sandbox.LAB_TASKS


@pytest.mark.skipif(not TASKS_APPLY, reason="this kernel counts all your processes")
def test_a_real_fork_bomb_is_contained_and_ends(tmp_path, no_cgroup):
    # Only after proving the limit is on, because this is a real one.
    assert bash(tmp_path, "ulimit -u").output.strip() == str(sandbox.LAB_TASKS)
    started = time.monotonic()
    done = sandbox.run_in_lab(tmp_path, ["bash", "-c", "b() { b | b & }; b; sleep 60"], timeout=2)
    assert done.timed_out and time.monotonic() - started < 15


@pytest.mark.skipif(shutil.which("python3") is None, reason="needs python3 in the lab")
def test_a_memory_hog_fails_without_a_cgroup(tmp_path, no_cgroup):
    size = (sandbox.LAB_MEMORY_KB + 1024) * 1024
    done = bash(tmp_path, f'python3 -c "bytearray({size})"; echo shell-alive')
    assert "MemoryError" in done.output and "shell-alive" in done.output


def test_in_memory_folders_are_capped_and_dev_is_read_only(tmp_path, monkeypatch, no_cgroup):
    if not sandbox._bwrap_can_size_tmpfs():
        pytest.skip("this bubblewrap can't size a tmpfs")
    monkeypatch.setattr(sandbox, "LAB_TMP_BYTES", 1024 * 1024)
    script = """
head -c 3000000 /dev/zero > /tmp/big 2>/dev/null; wc -c < /tmp/big
head -c 3000000 /dev/zero > /dev/shm/big 2>/dev/null; wc -c < /dev/shm/big
echo x > /dev/planted 2>/dev/null && echo planted-in-dev
"""
    sizes = bash(tmp_path, script).output.split()
    assert "planted-in-dev" not in sizes
    assert int(sizes[0]) <= 1024 * 1024 and int(sizes[1]) <= 1024 * 1024


def test_recipes_get_none_of_this(tmp_path):
    """Their sandbox is separate, and this must not loosen or change it."""
    arguments = sandbox._bwrap_arguments(tmp_path)
    assert "/dev/shm" not in arguments and sandbox.LAB_SECRET_DIR not in arguments


def test_filling_the_disk_is_stopped(tmp_path, monkeypatch, no_cgroup):
    monkeypatch.setattr(sandbox, "LAB_DISK_KB", 1024)
    monkeypatch.setattr(sandbox, "LAB_WATCH_SECONDS", 0.2)
    script = "i=0; while :; do head -c 100000 /dev/zero > /lab/file$i; i=$((i + 1)); done"
    started = time.monotonic()
    done = sandbox.run_in_lab(tmp_path, ["bash", "-c", script], timeout=30)
    assert done.exit_code is None and not done.timed_out
    assert time.monotonic() - started < 15


def test_measuring_a_folder_copes_with_what_a_learner_can_do(tmp_path):
    keep = tmp_path.parent / f"keep-{tmp_path.name}"
    keep.mkdir()
    (keep / "big").write_bytes(b"x" * 2_000_000)
    (tmp_path / "small").write_bytes(b"x" * 10_000)
    os.symlink(keep, tmp_path / "link")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        size = sandbox.lab_disk_kb(tmp_path)
    finally:
        locked.chmod(0o700)
    # It counts what's there, and doesn't follow a link to what isn't.
    assert size is not None and size < 1000
    assert not sandbox.lab_too_big(tmp_path)


def test_a_folder_that_cannot_be_measured_counts_as_too_big(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "lab_disk_kb", lambda _lab: None)
    assert sandbox.lab_too_big(tmp_path)


class TestWithSystemd:
    """The stronger limit, on your real user session. It makes a short-lived scope and no files."""

    @pytest.fixture(autouse=True)
    def real_session(self, monkeypatch):
        runtime = f"/run/user/{os.getuid()}"
        if not os.path.exists(f"{runtime}/bus") or shutil.which("systemd-run") is None:
            pytest.skip("needs a systemd user session")
        # conftest points this at a temporary folder, where there's no session to talk to.
        monkeypatch.setenv("XDG_RUNTIME_DIR", runtime)
        sandbox._scope_works.cache_clear()
        if not sandbox._scope_works(runtime):
            pytest.skip("this system doesn't delegate those limits")
        yield
        sandbox._scope_works.cache_clear()

    def test_a_hog_is_stopped_and_the_shell_lives(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sandbox, "LAB_MEMORY_KB", 128 * 1024)
        sandbox._scope_works.cache_clear()
        size = 512 * 1024 * 1024
        script = f'python3 -c "b = bytearray({size})"; echo "hog=$?"; echo shell-alive'
        done = bash(tmp_path, script)
        assert "shell-alive" in done.output
        assert "hog=137" in done.output or "hog=1" in done.output

    def test_the_task_limit_holds_in_a_scope(self, tmp_path):
        assert 0 < processes_started(tmp_path) <= sandbox.LAB_TASKS

    def test_a_level_cannot_read_your_environment_through_systemd_run(self, tmp_path, monkeypatch):
        """systemd-run fills in ${VAR} itself unless told not to, before the sandbox clears it."""
        monkeypatch.setenv("ATHENA_TEST_SECRET", "from-your-environment")
        script = 'echo "braces=${ATHENA_TEST_SECRET:-none}"; echo "home=${HOME}"; '
        script += 'x=a.txt; echo "${x%.txt}"'
        output = bash(tmp_path, script).output
        assert "from-your-environment" not in output
        assert "braces=none" in output and "home=/lab" in output and "\na\n" in output

    def test_ulimit_v_is_left_off_in_a_scope(self, tmp_path):
        """A cgroup counts memory properly, and programs that map a lot of memory still run."""
        assert bash(tmp_path, "ulimit -v").output.strip() == "unlimited"


def test_with_no_systemd_session_it_falls_back(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    sandbox._scope_works.cache_clear()
    assert sandbox.lab_scope() == []
    sandbox._scope_works.cache_clear()
    assert bash(tmp_path, "ulimit -v").output.strip() == str(sandbox.LAB_MEMORY_KB)
