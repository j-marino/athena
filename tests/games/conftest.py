"""A machine meant to test levels must not skip them quietly.

Set ATHENA_REQUIRE_SANDBOX=1 on CI, so a missing sandbox fails the run, rather than most of these
tests being skipped and the run still looking fine. See docs/plan.md, section 7.5.
"""

import os

import pytest

from athena.core import sandbox
from athena.tools.games import netlab


def pytest_collection_modifyitems(config, items):
    if not os.environ.get("ATHENA_REQUIRE_SANDBOX"):
        return
    if not sandbox.available():
        pytest.exit("ATHENA_REQUIRE_SANDBOX is set, and bubblewrap isn't working.", returncode=5)
    if not netlab.available():
        pytest.exit(
            "ATHENA_REQUIRE_SANDBOX is set, and user namespaces aren't allowed in the sandbox.",
            returncode=5,
        )
