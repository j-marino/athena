import sys
import textwrap

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import Discovery, discover
from athena.core.tool import Tool

GOOD_TOOL = """
    import typer
    from athena.core.tool import Tool

    def _cli():
        app = typer.Typer()

        @app.command()
        def ping():
            print("pong")

        @app.command()
        def other():
            pass

        return app

    TOOL = Tool(name="{name}", title="{name}", description="A test tool.", cli=_cli)
"""


@pytest.fixture
def tools_package(tmp_path, monkeypatch, request):
    """A throwaway tools package, to show that a new folder is all a tool needs."""
    package_name = f"fake_tools_{request.node.name}"
    root = tmp_path / package_name
    root.mkdir()
    (root / "__init__.py").write_text("")
    monkeypatch.syspath_prepend(tmp_path)

    def add(folder, source):
        path = root / folder
        path.mkdir()
        (path / "__init__.py").write_text(textwrap.dedent(source))

    yield package_name, add
    for module in [m for m in sys.modules if m.startswith(package_name)]:
        del sys.modules[module]


def test_new_folder_is_discovered(tools_package):
    package, add = tools_package
    add("alpha", GOOD_TOOL.format(name="alpha"))
    result = discover(package)
    assert [tool.name for tool in result.tools] == ["alpha"]
    assert result.failures == {}


def test_tool_that_fails_to_import_does_not_affect_others(tools_package):
    package, add = tools_package
    add("alpha", GOOD_TOOL.format(name="alpha"))
    add("broken", "import a_module_that_does_not_exist")
    result = discover(package)
    assert [tool.name for tool in result.tools] == ["alpha"]
    assert "a_module_that_does_not_exist" in result.failures["broken"]


def test_folder_without_tool_is_reported(tools_package):
    package, add = tools_package
    add("empty", "")
    assert "TOOL" in discover(package).failures["empty"]


def test_name_must_match_folder(tools_package):
    package, add = tools_package
    add("alpha", GOOD_TOOL.format(name="beta"))
    assert "folder" in discover(package).failures["alpha"]


def test_private_folders_are_skipped(tools_package):
    package, add = tools_package
    add("_shared", "")
    assert discover(package) == Discovery()


def test_new_tool_gets_a_cli_command(tools_package):
    package, add = tools_package
    add("alpha", GOOD_TOOL.format(name="alpha"))
    result = CliRunner().invoke(build_app(discover(package)), ["alpha", "ping"])
    assert result.exit_code == 0
    assert "pong" in result.output


def test_failing_tool_cli_warns_without_stopping_others(tools_package):
    package, add = tools_package
    add("alpha", GOOD_TOOL.format(name="alpha"))

    def broken_cli():
        raise RuntimeError("no cli today")

    discovery = discover(package)
    discovery.tools.append(Tool(name="bad", title="Bad", description="", cli=broken_cli))
    result = CliRunner().invoke(build_app(discovery), ["alpha", "ping"])
    assert result.exit_code == 0
    assert "pong" in result.output
    assert "no cli today" in result.output
