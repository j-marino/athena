import json

from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover

runner = CliRunner()
APP = build_app(discover())


def test_decode_command():
    result = runner.invoke(APP, ["decode", "auto", "666c61677b6865787d", "--json"])
    assert json.loads(result.stdout)[0]["value"] == "flag{hex}"


def test_decode_reads_stdin():
    result = runner.invoke(APP, ["decode", "auto", "-"], input="666c61677b6865787d\n")
    assert "flag{hex}" in result.stdout


def test_nothing_recognised():
    assert "Nothing recognised" in runner.invoke(APP, ["decode", "auto", "plain"]).stdout


def test_indicators_command():
    result = runner.invoke(APP, ["indicators", "scan", "see CVE-2024-3094", "--json"])
    assert json.loads(result.stdout)[0]["value"].endswith("/CVE-2024-3094")
