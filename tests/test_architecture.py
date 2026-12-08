"""Keeps tools independent, so any tool can be added, changed or removed on its own."""

import ast
import pkgutil
import sys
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


AI_LIBRARIES = ("openai", "anthropic", "ollama", "llama_cpp", "transformers", "langchain", "torch")


def test_no_ai_libraries_anywhere():
    """Athena's answers come from written rules, so anyone can check how it got them."""
    for path in SRC.rglob("*.py"):
        for module in imported_modules(path):
            assert module.split(".")[0] not in AI_LIBRARIES, f"{path}: {module}"


def test_the_contract_only_uses_the_standard_library():
    for path in (SRC / "contract").rglob("*.py"):
        for module in imported_modules(path):
            assert module.split(".")[0] in sys.stdlib_module_names, f"{path}: {module}"


def test_system_checks_cannot_reach_the_network_or_start_programs_themselves():
    """Everything they run goes through safety.probe, which has a fixed list of commands."""
    for path in (SRC / "domains").rglob("*.py"):
        for module in imported_modules(path):
            name = module.split(".")[0]
            assert name not in ("subprocess", "socket", "httpx", "requests"), f"{path}: {module}"
            assert not module.startswith(("athena.tools", "athena.tui")), f"{path}: {module}"


def test_domains_do_not_import_each_other():
    domains = [entry for entry in (SRC / "domains").iterdir() if entry.is_dir()]
    for domain in domains:
        if domain.name == "__pycache__":
            continue
        for path in domain.rglob("*.py"):
            for module in imported_modules(path):
                if module.startswith("athena.domains."):
                    assert module.split(".")[2] == domain.name, f"{path}: {module}"
