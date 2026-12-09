"""Fixtures for recon's tests: the outputs recorded from a real machine.

The fixtures were recorded from a real Fedora 45 KDE laptop by `scripts/record_recon_fixtures.py`,
with other people's identifiers replaced (its docstring lists how). `fixtures/commands/NAME` is a
probe's output and `NAME.exit` its exit code. `fixtures/sys` is a copy of the sysfs USB tree, with
its links, for a collector's `sys_root`. `fixtures/files` holds plain file reads.

Tests run with `--import-mode=importlib`, so use these as pytest fixtures rather than importing
this file.
"""

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def recon_fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def sys_root() -> Path:
    """A copy of /sys with this machine's USB tree, for a collector's `sys_root`."""
    return FIXTURES / "sys"


@pytest.fixture
def command_output():
    """A recorded probe's output, by its file name, like `ss-tunae.txt`."""

    def read(name: str) -> str:
        return (FIXTURES / "commands" / name).read_text()

    return read


@pytest.fixture
def probe_source(command_output):
    """A recorded probe, shaped like a source in a snapshot: argv, exit code, failure, stdout."""

    def source(name: str, argv: tuple[str, ...]) -> dict:
        code = int((FIXTURES / "commands" / f"{name}.exit").read_text())
        return {
            "argv": list(argv),
            "exit_code": code,
            "failure": "" if code == 0 else "failed",
            "stdout": command_output(name),
            "truncated": False,
        }

    return source
