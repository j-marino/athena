"""A crash in the sandbox stays out of your system's crash reporter and crash viewer."""

import re

import pytest

from athena.core import sandbox

pytestmark = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
LIMITS = "grep -i '^max core file size' /proc/self/limits"


def core_limit(output: str) -> tuple[str, str]:
    """The soft and hard core limits, in bytes."""
    match = re.search(r"Max core file size\s+(\S+)\s+(\S+)", output)
    assert match, output
    return match[1], match[2]


def test_a_recipe_cannot_reach_the_crash_reporter(tmp_path):
    target = tmp_path / "file"
    target.write_text("x")
    done = sandbox.run(LIMITS, target)
    assert core_limit(done.output) == ("1", "1")


def test_without_prlimit_core_files_are_still_off(tmp_path):
    """The fallback is ulimit -c 0: no core file, though a crash reporter may still log it."""
    script = sandbox.NO_CRASH_REPORTS.replace("prlimit", "/nonexistent/prlimit")
    done = sandbox._run(
        [*sandbox._bwrap_arguments(None), "bash", "-c", f"{script}{LIMITS}"], 10, None
    )
    assert core_limit(done.output) == ("0", "0")
