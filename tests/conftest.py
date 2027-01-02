"""Shared test setup: private folders for every test, and how many workers to use."""

import os

import pytest

from athena.core import distro, recipes
from athena.safety import probe


@pytest.hookimpl(optionalhook=True)
def pytest_xdist_auto_num_workers(config):
    """How many workers `-n auto` (the default) starts. Half the cores, at most 6.

    That keeps a laptop usable: each worker can run a sandbox or a real terminal.
    ATHENA_TEST_WORKERS sets it exactly.
    Naming one test, or using --pdb, runs in this process, so a debugger and -s work as usual.
    """
    chosen = os.environ.get("ATHENA_TEST_WORKERS")
    if chosen:
        return int(chosen)
    if config.getoption("usepdb") or config.getoption("capture") == "no":
        return 0
    if config.args and all("::" in str(argument) for argument in config.args):
        return 0
    return max(1, min(6, (os.cpu_count() or 2) // 2))


@pytest.fixture(autouse=True)
def isolated_athena_folders(tmp_path_factory, monkeypatch):
    """Tests never see your own recipes, history or progress, and start with no recipes at all."""
    root = tmp_path_factory.mktemp("athena-home")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(root / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(root / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(root / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(root / "cache"))
    # The terminal assistant's marker and commands go here, never to your real runtime folder.
    runtime = root / "runtime"
    runtime.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    # Tests never read or change your real shell startup files.
    monkeypatch.setenv("HOME", str(root / "home"))
    # No test ever asks the real sudo for a password.
    monkeypatch.setattr(probe, "_SUDO", ())
    monkeypatch.setattr(recipes, "BUILTIN_DIR", root / "builtin-recipes")
    monkeypatch.setattr(recipes, "part_recipe_dirs", list)
    # Hints name this machine's package manager, so tests read a fixed Fedora instead of yours.
    release = root / "os-release"
    release.write_text('ID=fedora\nVERSION_ID=45\nPRETTY_NAME="Fedora Linux 45"\n')
    monkeypatch.setattr(distro, "OS_RELEASE", (release,))
