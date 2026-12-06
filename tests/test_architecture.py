"""Keeps tools independent, so any tool can be added, changed or removed on its own."""

import ast
import pkgutil
from pathlib import Path

import pytest

import athena
import athena.tools
from athena.core.registry import discover

SRC = Path(athena.__file__).parent
TOOL_FOLDERS = [info.name for info in pkgutil.iter_modules(athena.tools.__path__) if info.ispkg]


def imported_modules(path):
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.module
            yield from (f"{node.module}.{alias.name}" for alias in node.names)


@pytest.mark.parametrize("folder", TOOL_FOLDERS)
def test_tools_do_not_import_each_other(folder):
    allowed = f"athena.tools.{folder}"
    for path in (SRC / "tools" / folder).rglob("*.py"):
        for module in imported_modules(path):
            if module.startswith("athena.tools."):
                assert module == allowed or module.startswith(f"{allowed}."), f"{path}: {module}"


def test_core_and_shell_do_not_import_specific_tools():
    for folder in ("core", "tui"):
        for path in (SRC / folder).rglob("*.py"):
            for module in imported_modules(path):
                assert not module.startswith("athena.tools."), f"{path}: {module}"
    for module in imported_modules(SRC / "cli.py"):
        assert not module.startswith("athena.tools."), module


def test_all_shipped_tools_load():
    assert discover().failures == {}
