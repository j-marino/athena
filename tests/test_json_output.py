"""Every command that reports something can be read by a program, in one shape."""

import json

import pytest
import typer.main
from typer.testing import CliRunner

from athena.cli import SCHEMA_FILE, build_app
from athena.contract import SCHEMA
from athena.core.findings import Finding
from athena.core.registry import discover
from athena.core.report import contract_finding

runner = CliRunner()
# Commands that don't report anything, and why. Adding one here is a decision.
NO_JSON = {
    # They take over the terminal, or wait on a person or run until stopped.
    "ctf open": "opens the TUI",
    "games play": "plays in your terminal",
    "systems play": "plays in your terminal",
    "systems shell": "opens a shell in your terminal",
    "systems picture": "steps through pictures in your terminal",
    "systems reset": "asks first",
    "systems forget": "asks first",
    "overview watch": "runs until stopped",
    "install": "asks first, then reinstalls",
    "remove": "asks first, then reinstalls",
    "update": "asks first, then reinstalls",
    "assist install": "asks first",
    "tips on": "asks first",
    "background on": "asks first",
    "background off": "one change",
    "background notifications": "one change",
    # They change one thing, and say so in a line.
    "assist uninstall": "one change",
    "assist ideas": "one change, or a short on/off list",
    "games detail": "one change",
    "games new": "prints a path",
    "osint person add": "one change",
    "osint person delete": "one change",
    "osint person edit": "one change",
    "osint person link": "one change",
    "osint socials": "opens a browser",
    "osint update-sites": "one change",
    "overview trust add": "one change",
    "overview trust remove": "one change",
    "recipes copy": "prints a path",
    "recon radio forget": "one change",
    "recon network forget": "one change",
    "recon network name": "one change",
    "recon network scope add": "one change",
    "recon network scope remove": "one change",
    "recon radio name": "one change",
    "recon radio remember": "one change",
    "recipes disable": "one change",
    "recipes enable": "one change",
    "recipes new": "prints a path",
    "systems clean": "one change",
    "systems path": "prints a path",
    "systems start": "prints a path",
    "tips forget": "one change",
    "tips ignore": "one change",
    "tips level": "one change",
    "tips mute": "one change",
    "tips off": "one change",
    "tips pause": "one change",
    "tips quiet": "one change",
    "tips resume": "one change",
    "tips session-end": "used by the shell hook",
    "tips wrong": "one change",
    "web scope add": "one change",
    "web scope remove": "one change",
    "wordlists default": "one change",
    "wordlists get": "downloads, with progress",
    "wordlists remove": "one change",
    # They print text meant to be read or piped as it is.
    "assist hook": "prints shell code",
    "assist status": "one line",
    "schema": "prints the schema itself",
    "collect": "has --print",
    "debug-bundle": "writes a JSON file",
    "writeup": "prints Markdown",
}


def leaves(command, path=()):
    children = getattr(command, "commands", None)
    if children:
        for name, child in sorted(children.items()):
            yield from leaves(child, (*path, name))
    else:
        yield " ".join(path), command


def all_commands():
    return dict(leaves(typer.main.get_command(build_app(discover()))))


def test_every_command_has_json_or_a_stated_reason_not_to():
    missing = [
        name
        for name, command in all_commands().items()
        if name not in NO_JSON
        and not any("--json" in getattr(param, "opts", ()) for param in command.params)
    ]
    assert missing == []


def test_the_reasons_list_has_no_leftovers():
    assert set(NO_JSON) - set(all_commands()) == set()


@pytest.mark.parametrize(
    "arguments",
    [
        ["recipes", "list", "--json"],
        ["recipes", "where", "--json"],
        ["recipes", "history", "ctf", "--json"],
        ["wordlists", "list", "--json"],
        ["wordlists", "where", "--json"],
        ["web", "scope", "list", "--json"],
        ["overview", "trust", "list", "--json"],
        ["explain", "--json"],
    ],
)
def test_listing_commands_use_the_same_outer_shape(arguments):
    result = runner.invoke(build_app(discover()), arguments)
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["schema"] == SCHEMA and data["status"] == "ok" and "data" in data


def test_a_lesson_comes_back_whole():
    result = runner.invoke(build_app(discover()), ["explain", "memory", "--json"])
    lesson = json.loads(result.stdout)["data"]
    assert lesson["topic"] == "memory" and "available" in lesson["text"]


def test_an_older_finding_has_the_shape_of_a_new_one():
    finding = Finding("a.txt", "flag", "misc", "flag{x}", "Found it.", ("strings a.txt",))
    data = contract_finding(finding, "ctf")
    required = json.loads(SCHEMA_FILE.read_text())["$defs"]["finding"]["required"]
    assert set(required) <= set(data)
    assert data["rule_stability"] == "provisional" and data["class"] == "answer"
    assert data["contains_external_text"]
    assert data["actions"] == [
        {"script": "strings a.txt", "effect": "unknown", "safe_to_run": False}
    ]


def test_the_same_finding_keeps_its_id():
    one = Finding("a", "clue", "misc", "T", "One detail")
    two = Finding("a", "clue", "misc", "T", "Another detail")
    assert contract_finding(one, "ctf")["id"] == contract_finding(two, "ctf")["id"]


def test_control_codes_never_reach_the_json():
    finding = Finding("a\x1b[31m", "clue", "misc", "T\x1b[31m", "D\x1b[31m", ("c\x1b[31m",))
    assert "\\u001b" not in json.dumps(contract_finding(finding, "ctf"))


def test_the_schema_command_prints_valid_schema():
    result = runner.invoke(build_app(discover()), ["schema"])
    data = json.loads(result.stdout)
    assert data["$id"] == SCHEMA


def _check(value, schema, defs):
    """Enough of JSON Schema to prove real reports match, without adding a dependency."""
    if "$ref" in schema:
        schema = defs[schema["$ref"].rsplit("/", 1)[1]]
    if "const" in schema:
        assert value == schema["const"]
    if "enum" in schema:
        assert value in schema["enum"], value
    kinds = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}
    if "type" in schema:
        assert isinstance(value, kinds[schema["type"]]), value
    for name in schema.get("required", []):
        assert name in value, name
    if isinstance(value, dict):
        for name, inner in schema.get("properties", {}).items():
            if name in value:
                _check(value[name], inner, defs)
    if isinstance(value, list) and "items" in schema:
        for item in value:
            _check(item, schema["items"], defs)


def test_real_reports_match_the_schema(tmp_path):
    schema = json.loads(SCHEMA_FILE.read_text())
    (tmp_path / "a.txt").write_text("flag{real_report}")
    app = build_app(discover())
    data = json.loads(runner.invoke(app, ["ctf", "analyze", str(tmp_path), "--json"]).stdout)
    assert data["findings"]
    _check(data, schema, schema["$defs"])
    boot = json.loads(runner.invoke(app, ["system", "boot", "--json"]).stdout)
    _check(boot, schema, schema["$defs"])
