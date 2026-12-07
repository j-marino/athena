from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import recipes
from athena.core.registry import discover

runner = CliRunner()


def run(*args):
    return runner.invoke(build_app(discover()), list(args))


def test_new_list_disable_and_enable():
    result = run("recipes", "new", "forensics", "look-inside")
    file = recipes.user_dir() / "forensics" / "look-inside.sh"
    assert result.exit_code == 0 and result.output.strip() == str(file)
    assert "look-inside: Look inside" in run("recipes", "list").output
    assert run("recipes", "disable", "forensics", "look-inside").exit_code == 0
    assert not recipes.load_section("forensics").get("look-inside").enabled
    run("recipes", "enable", "forensics", "look-inside")
    assert recipes.load_section("forensics").get("look-inside").enabled
    assert run("recipes", "new", "forensics", "look-inside").exit_code == 1


def test_bad_names_are_refused():
    assert run("recipes", "new", "Bad Section", "x").exit_code == 1
    assert run("recipes", "new", "ctf", "../escape").exit_code == 1


def test_ctf_analyze_only_goes_into_subfolders_with_recursive(tmp_path):
    (tmp_path / "top.txt").write_text("a file at the top, so it isn't scanned inside by itself")
    (tmp_path / "inner").mkdir()
    (tmp_path / "inner" / "a.txt").write_text("flag{deep_down}")
    assert "flag{deep_down}" not in run("ctf", "analyze", str(tmp_path)).output
    assert "flag{deep_down}" in run("ctf", "analyze", str(tmp_path), "--recursive").output
