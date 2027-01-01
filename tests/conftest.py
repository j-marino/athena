"""Shared test setup: private folders for every test, and the quick and full ways to run the suite.

A plain `uv run pytest` is the quick everyday run. It leaves out tests marked `slow`, which are the
ones that play levels for real, and says how many it left out. `uv run pytest --full` (or
ATHENA_FULL_TESTS=1) runs everything. CI sets ATHENA_REQUIRE_FULL=1, which refuses a quick run and
turns a skipped level proof into a failure, so the full proof can't quietly not happen there.
"""

import os

import pytest

from athena.core import recipes

FULL_HINT = "Run 'uv run pytest --full' to play every level for real."
# Level engines that need large downloads, from `athena games get`. Without them a proof can only
# skip, so only test_live_backends.py, with ATHENA_GAMES_DOWNLOADS set, plays these for real.
NEEDS_DOWNLOADS = ("container", "cluster")


def pytest_addoption(parser):
    parser.addoption(
        "--full",
        action="store_true",
        default=False,
        help="also play every level for real, the slow tests (same as ATHENA_FULL_TESTS=1)",
    )


def _full(config) -> bool:
    return config.getoption("--full") or bool(os.environ.get("ATHENA_FULL_TESTS"))


def _required(config) -> bool:
    return bool(os.environ.get("ATHENA_REQUIRE_FULL"))


def _asked_for_by_name(config) -> bool:
    """Someone who names one test, or picks tests with -m, wants exactly that, slow or not."""
    if config.option.markexpr:
        return True
    return any("::" in str(argument) for argument in config.args)


def pytest_configure(config):
    if _required(config) and not _full(config):
        raise pytest.UsageError(
            "ATHENA_REQUIRE_FULL is set, so this run must be the full proof. Add --full."
        )


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items):
    if _full(config):
        _longest_first(items)
        return
    if _asked_for_by_name(config):
        return
    slow = [item for item in items if item.get_closest_marker("slow")]
    if not slow:
        return
    items[:] = [item for item in items if not item.get_closest_marker("slow")]
    config.hook.pytest_deselected(items=slow)
    config.stash[_LEFT_OUT] = len(slow)
    if hasattr(config, "workeroutput"):
        config.workeroutput["athena_left_out"] = len(slow)


_LEFT_OUT = pytest.StashKey[int]()


def _longest_first(items) -> None:
    """Start the level proofs first, so workers don't sit idle at the end waiting for one.

    The Rust proofs go first, latest chapter first: the final projects take the longest (kv-server
    alone is over a minute and a half). Everything else keeps its order.
    """
    slow = [item for item in items if item.get_closest_marker("slow")]
    rust = [item for item in slow if item.nodeid.startswith("tests/systems/")]
    other_slow = [item for item in slow if not item.nodeid.startswith("tests/systems/")]
    rest = [item for item in items if not item.get_closest_marker("slow")]
    rust.sort(key=lambda item: getattr(item.callspec.params["level"], "chapter", ""), reverse=True)
    items[:] = [*rust, *other_slow, *rest]


@pytest.hookimpl(optionalhook=True)
def pytest_testnodedown(node, error):
    """Under xdist the workers collect, so each tells the main process what it left out."""
    left_out = getattr(node, "workeroutput", {}).get("athena_left_out")
    if left_out is not None:
        node.config.stash[_LEFT_OUT] = left_out


def pytest_terminal_summary(terminalreporter, config):
    left_out = config.stash.get(_LEFT_OUT, 0)
    if left_out:
        terminalreporter.write_line(
            f"This was the quick run. It left out {left_out} slow tests. {FULL_HINT}",
            yellow=True,
        )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """On a machine meant to prove levels, a level proof that skips is a failure."""
    outcome = yield
    report = outcome.get_result()
    if not (_required(item.config) and report.skipped and item.get_closest_marker("slow")):
        return
    level = getattr(item, "callspec", None) and item.callspec.params.get("level")
    if getattr(level, "backend", None) in NEEDS_DOWNLOADS:
        return
    reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else str(report.longrepr)
    report.outcome = "failed"
    report.longrepr = f"ATHENA_REQUIRE_FULL is set, and this proof skipped: {reason}"


@pytest.hookimpl(optionalhook=True)
def pytest_xdist_auto_num_workers(config):
    """How many workers `-n auto` (the default) starts. Half the cores, at most 6.

    That keeps a laptop usable: each worker can run a sandbox, a real terminal or a Rust build,
    and a Rust build uses several cores and a lot of memory. ATHENA_TEST_WORKERS sets it exactly.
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
    monkeypatch.setattr(recipes, "BUILTIN_DIR", root / "builtin-recipes")
    monkeypatch.setattr(recipes, "part_recipe_dirs", lambda: [])
