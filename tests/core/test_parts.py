import json
import subprocess
import sys
import textwrap

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import parts
from athena.core.registry import discover

runner = CliRunner()


def make_package(tmp_path, monkeypatch, name, parts_source):
    package = tmp_path / name
    package.mkdir()
    (package / "__init__.py").write_text("")
    for folder, source in parts_source.items():
        (package / folder).mkdir()
        (package / folder / "__init__.py").write_text(textwrap.dedent(source))
    monkeypatch.syspath_prepend(tmp_path)
    return name


GOOD = """
    from pathlib import Path
    from athena.core.parts import Part
    PART = Part(name="good", title="Good", summary="S", root=Path(__file__).parent, tools=("x",))
"""


def test_a_part_is_found_by_adding_a_folder(tmp_path, monkeypatch):
    package = make_package(tmp_path, monkeypatch, "fake_parts_a", {"good": GOOD})
    assert [part.name for part in parts.discover_parts(package).parts] == ["good"]


def test_a_broken_part_does_not_stop_the_others(tmp_path, monkeypatch):
    package = make_package(
        tmp_path,
        monkeypatch,
        "fake_parts_b",
        {
            "good": GOOD,
            "broken": "raise ImportError('nope')",
            "wrongname": GOOD,
            "old": GOOD.replace('name="good"', 'name="old"').replace(
                'tools=("x",)', 'tools=("x",), api=999'
            ),
        },
    )
    found = parts.discover_parts(package)
    assert [part.name for part in found.parts] == ["good"]
    assert set(found.failures) == {"broken", "wrongname", "old"}
    assert "nope" in found.failures["broken"] and "older or newer" in found.failures["old"]


def test_every_part_describes_itself_and_matches_the_catalogue():
    found = parts.installed()
    assert found.failures == {}
    assert {part.name for part in found.parts} == set(parts.catalogue())
    for part in found.parts:
        entry = parts.catalogue()[part.name]
        assert part.title == entry["title"] and list(part.tools) == entry["tools"]


def test_every_shipped_tool_belongs_to_exactly_one_part():
    owned = [tool for part in parts.installed().parts for tool in part.tools]
    assert len(owned) == len(set(owned))
    shipped = {tool.name for tool in discover().tools}
    assert shipped - set(owned) == {"recipes"}, (
        "recipes stays in core, and everything else in a part"
    )
    assert set(owned) <= shipped


def test_a_missing_part_is_named(monkeypatch):
    monkeypatch.setattr(parts, "installed", lambda: parts.PartDiscovery())
    assert parts.missing_part_for("ctf") == "ctf"
    assert parts.missing_part_for("steg") == "ctf"
    assert parts.missing_part_for("nonsense") is None
    assert (
        parts.not_installed_message("ctf") == "CTF isn't installed. To add it: athena install ctf"
    )
    assert "CTF" in parts.absent()


def test_nothing_is_missing_when_everything_is_installed():
    assert parts.missing_part_for("ctf") is None
    assert parts.absent() == []


@pytest.mark.parametrize("arguments", [["parts"], ["parts", "--json"]])
def test_the_command_lists_them(arguments):
    result = runner.invoke(build_app(discover()), arguments)
    assert result.exit_code == 0
    assert "games" in result.stdout
    if "--json" in arguments:
        data = json.loads(result.stdout)
        assert all(row["installed"] for row in data["parts"]) and data["failures"] == {}


def run_without_ctf_tool(*arguments):
    code = (
        "import sys; from athena.core import parts, registry\n"
        "import athena.cli as cli\n"
        "real = registry.discover()\n"
        "gone = registry.Discovery([t for t in real.tools if t.name != 'ctf'])\n"
        "cli.discover = lambda: gone\n"
        "parts.missing_part_for = lambda name: 'ctf' if name == 'ctf' else None\n"
        f"sys.argv = ['athena', *{list(arguments)!r}]\n"
        "cli.app()\n"
    )
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)


def test_using_a_missing_part_says_how_to_get_it():
    done = run_without_ctf_tool("ctf", "analyze", ".")
    assert done.returncode == 5 and "athena install ctf" in done.stderr


def test_json_callers_get_json_when_a_part_is_missing():
    done = run_without_ctf_tool("ctf", "analyze", ".", "--json")
    assert done.returncode == 5 and "athena install ctf" in json.loads(done.stdout)["errors"][0]
