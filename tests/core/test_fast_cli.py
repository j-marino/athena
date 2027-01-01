"""The fast launcher, and `athena agent`."""

import json
import os
import subprocess
import sys

import pytest

from athena.core import agent_cli, agent_output, settings


def launch(*arguments, prelude=""):
    code = (
        f"import sys\n{prelude}\nfrom athena.fast_cli import main\n"
        f"sys.argv = ['athena', *{list(arguments)!r}]\ncode = main()\n"
        "loaded = sorted({'typer', 'rich', 'textual'} & set(sys.modules))\n"
        "print('LOADED', loaded, file=sys.stderr)\n"
        "raise SystemExit(code)"
    )
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("command", [["instructions"], ["stats"], ["stats", "--json"]])
def test_agent_commands_load_no_interface_libraries(command):
    done = launch("agent", *command)
    assert done.returncode == 0, done.stderr
    assert done.stderr.strip() == "LOADED []"


@pytest.mark.parametrize("target", sorted(agent_cli.INSTRUCTIONS))
def test_instructions_stay_short(target):
    assert len(agent_cli.INSTRUCTIONS[target].encode()) <= 600


def test_the_skill_has_frontmatter_with_one_sentence():
    head = agent_cli.INSTRUCTIONS["skill"].split("---\n")[1]
    fields = dict(line.split(": ", 1) for line in head.strip().splitlines())
    assert fields["name"] == "athena-linux-check"
    assert fields["description"].count(".") == 1


def test_write_makes_a_new_file_and_never_overwrites(tmp_path, capsys):
    target = tmp_path / "sub" / "AGENTS.md"
    assert agent_cli.run_agent(["instructions", "--write", str(target)]) == 0
    assert target.read_text() == agent_cli.INSTRUCTIONS["agents"]
    target.write_text("mine")
    assert agent_cli.run_agent(["instructions", "--write", str(target), "--json"]) == 1
    assert target.read_text() == "mine"
    assert "already exists" in capsys.readouterr().out
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "elsewhere")
    assert agent_cli.run_agent(["instructions", "--write", str(link)]) == 1
    assert not (tmp_path / "elsewhere").exists()


def test_root_is_refused_before_anything_runs(tmp_path):
    prelude = "import os\nos.geteuid = lambda: 0"
    target = tmp_path / "x"
    done = launch("agent", "instructions", "--write", str(target), prelude=prelude)
    assert done.returncode == 1 and "won't run as root" in done.stderr
    assert not target.exists()
    done = launch("agent", "stats", "--json", prelude=prelude)
    assert json.loads(done.stdout)["status"] == "error"
    done = launch("system", "boot", "--format", "agent", prelude=prelude)
    assert done.stdout.startswith("athena.agent/1 athena refused status=error")
    done = launch("--allow-root", "agent", "stats", prelude=prelude)
    assert done.returncode == 0, done.stderr


def test_other_commands_still_reach_the_full_cli():
    done = launch("explain", "boot-phases")
    assert done.returncode in (0, None) and "boot" in done.stdout


def test_the_log_holds_names_and_sizes_only(capsys):
    agent_output.log_agent_event(
        "system boot", ["--format=agent", "--finding", "secret-id"], 10, 90
    )
    file = settings.state_dir() / agent_output.LOG_NAME
    assert os.stat(file).st_mode & 0o777 == 0o600
    event = json.loads(file.read_text())
    assert set(event) == set(
        "ts subcommand agent flags source_bytes emitted_bytes dead_end_hits".split()
    )
    assert event["flags"] == ["--finding", "--format"] and "secret-id" not in file.read_text()
    assert agent_cli.run_agent(["stats", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)["data"]
    assert data["runs"] == 1 and data["saved_bytes"] == 80
    assert data["commands"]["system boot"]["emitted_bytes"] == 10


def test_the_log_rotates(monkeypatch):
    monkeypatch.setattr(agent_output, "MAX_LOG_BYTES", 10)
    for _ in range(3):
        agent_output.log_agent_event("x", [], 1, 1)
    assert (settings.state_dir() / (agent_output.LOG_NAME + ".1")).exists()
    assert agent_output.summarize_agent_events()["runs"] == 2


def test_the_format_order(monkeypatch):
    monkeypatch.setenv("ATHENA_FORMAT", "agent")
    assert agent_output.resolve_format(None) == "agent"
    assert agent_output.resolve_format(None, True) == "json"
    assert agent_output.resolve_format("text", True) == "text"
    monkeypatch.setenv("ATHENA_FORMAT", "nonsense")
    assert agent_output.resolve_format(None) == "text"


def test_report_commands_take_the_agent_format(tmp_path):
    from typer.testing import CliRunner

    from athena.cli import build_app
    from athena.core.registry import discover

    (tmp_path / "a.txt").write_text("flag{for_agents}")
    app = build_app(discover())
    for arguments in (
        ["ctf", "analyze", str(tmp_path), "--no-recipes"],
        ["steg", "analyze", str(tmp_path), "--no-recipes"],
        ["system", "boot"],
        ["system", "journal"],
        ["overview", "ssh"],
        ["recon", "usb"],
    ):
        result = CliRunner().invoke(app, [*arguments, "--format", "agent", "--detail", "brief"])
        assert result.stdout.startswith("athena.agent/1 "), (arguments, result.output)
        assert len(result.stdout.encode()) <= 1200, arguments
        assert "\x1b" not in result.stdout
