"""A machine meant to test levels must not skip them quietly.

Set ATHENA_REQUIRE_RUST=1 on CI, so a missing sandbox or compiler fails the run, rather than most of
these tests being skipped and the run still looking fine.
"""

import os

import pytest

from athena.tools.systems import checking


def pytest_collection_modifyitems(config, items):
    if os.environ.get("ATHENA_REQUIRE_RUST") and not checking.can_build():
        pytest.exit("ATHENA_REQUIRE_RUST is set, and bubblewrap or Rust is missing.", returncode=5)
