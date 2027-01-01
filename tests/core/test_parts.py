import json
import re
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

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
    assert shipped - set(owned) == {"agents", "ask", "recipes", "tokens"}, (
        "those stay in core, the rest in a part"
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
    assert "linux" in result.stdout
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


def source(*extras):
    from athena.core.update import Source

    return Source(Path("/x"), extras)


def test_adding_a_part_keeps_what_you_have():
    from athena.core import update

    assert update.with_parts(source("games"), ["ctf"]).requirement == "/x[ctf,games]"


def test_removing_a_part_keeps_the_rest_even_after_installing_all():
    from athena.core import update

    every = ["ctf", "games", "linux", "osint", "screen"]
    assert update.without_parts(source("all"), ["ctf"], every).extras == (
        "games",
        "linux",
        "osint",
        "screen",
    )
    assert update.without_parts(source("games"), ["games"], every).requirement == "/x"


def test_an_old_install_from_before_parts_keeps_everything_on_update():
    """snip used to mean everything plus snipping, so an old install mustn't lose tools."""
    root = tomllib.loads((Path(__file__).parents[2] / "pyproject.toml").read_text())
    extras = root["project"]["optional-dependencies"]
    assert len(extras["snip"]) == len(extras["all"])
    assert any("screen[snip]" in name for name in extras["snip"])


def test_every_part_has_an_extra_and_a_package_and_all_versions_agree():
    root_dir = Path(__file__).parents[2]
    root = tomllib.loads((root_dir / "pyproject.toml").read_text())
    extras = root["project"]["optional-dependencies"]
    version = root["project"]["version"]
    for name in parts.catalogue():
        assert extras[name] == [f"athena-{name}=={version}"]
        member = tomllib.loads((root_dir / "packages" / name / "pyproject.toml").read_text())
        assert member["project"]["version"] == version
        assert f"athena=={version}" in member["project"]["dependencies"]


def test_no_part_ships_a_file_that_another_also_ships():
    """Two wheels owning one file would break installs, so shared __init__ files stay in core."""
    root_dir = Path(__file__).parents[2]
    for member in (root_dir / "packages").iterdir():
        athena_dir = member / "src" / "athena"
        assert not (athena_dir / "__init__.py").exists(), member
        for shared in ("tools", "domains", "parts"):
            assert not (athena_dir / shared / "__init__.py").exists(), member


def test_each_parts_imports_are_declared_by_it():
    """A part can't lean on what another happens to install."""
    third_party = {
        "httpx": "httpx",
        "yaml": "pyyaml",
        "PIL": "pillow",
        "pytesseract": "pytesseract",
    }
    third_party |= {"zxingcpp": "zxing-cpp", "jeepney": "jeepney", "PySide6": "pyside6-essentials"}
    root_dir = Path(__file__).parents[2]
    # Switching from the games branch leaves folders holding only __pycache__.
    for project in (root_dir / "packages").glob("*/pyproject.toml"):
        member = project.parent
        data = tomllib.loads(project.read_text())
        wanted = " ".join(data["project"]["dependencies"])
        wanted += " ".join(sum(data["project"].get("optional-dependencies", {}).values(), []))
        for file in member.rglob("*.py"):
            for match in re.finditer(r"^\s*(?:import|from) (\w+)", file.read_text(), re.M):
                package = third_party.get(match[1])
                assert package is None or package in wanted, f"{file}: {match[1]}"
    core = tomllib.loads((root_dir / "pyproject.toml").read_text())["project"]["dependencies"]
    assert sorted(name.split(">")[0] for name in core) == ["rich", "textual", "typer"]
