"""The list of commands an agent searches, and the short help it gets from a pipe."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from athena.core import catalogue, parts

ROOT = Path(__file__).resolve().parents[2]
QUESTIONS = {
    "why does my laptop take so long to boot": "system boot",
    "what is listening on my ports": "overview ports",
    "show errors from the system log": "system journal",
    "the computer feels sluggish right now": "system bottlenecks",
    "has anyone tried to log in to this machine": "overview activity",
    "is my ssh server configured safely": "overview ssh",
    "which packages can I remove": "packages",
    "are there security updates waiting": "overview updates",
    "is the disk full": "overview health",
    "who has sudo on this box": "overview accounts",
    "what devices are on my home network": "recon network devices",
    "which programs are talking to the internet": "recon connections",
    "is this usb stick dangerous": "recon usb",
    "what wifi networks are nearby": "recon radio",
    "draw a map of the network": "recon map",
    "what is my public ip address": "recon public",
    "find the flag in this challenge file": "ctf analyze",
    "is there something hidden in this image": "steg analyze",
    "decode this base64 string": "decode auto",
    "read the text in a screenshot": "screen scan",
    "find hidden pages on a website": "web discover",
    "look at a site's headers and cookies": "web inspect",
    "get the rockyou wordlist": "wordlists get",
    "has this already been tried before": "lib preflight",
    "save what I learned for next time": "lib record",
    "which task should I take next": "agent task",
    "what did the last session leave for me": "lib handoff",
    "let a teammate use my task board": "team invite",
    "how many tokens has athena saved": "agent stats",
    "what does tar -xzf do": "cmd explain",
    "is this shell command safe to run": "cmd check",
    "are my other machines online": "fleet status",
    "find accounts for a username": "osint username",
}


@pytest.mark.parametrize(("question", "command"), QUESTIONS.items())
def test_a_question_finds_its_command(question, command):
    assert command in [found.name for found in catalogue.find(question)]


def test_an_answer_is_short_and_says_who_may_run_it():
    for question in QUESTIONS:
        lines = [catalogue.line(found) for found in catalogue.find(question)]
        assert len("\n".join(lines)) < 900
        assert all("  [" in line for line in lines)


def test_the_list_matches_the_cli():
    if len(parts.installed().parts) < len(parts.catalogue()):
        pytest.skip("needs every part")
    spec = importlib.util.spec_from_file_location("catalogue_script", ROOT / "scripts/catalogue.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    kept = json.loads(catalogue.FILE.read_text(encoding="utf-8"))
    entries = script.merged(kept)
    assert not script.problems(entries), "add what's missing to commands.json by hand"
    assert entries == kept, "run: uv run python scripts/catalogue.py"


def test_a_command_from_a_missing_part_says_so(monkeypatch):
    monkeypatch.setattr(parts, "missing_part_for", {"osint": "osint"}.get)
    found = catalogue.find("find accounts for a username")
    assert "Needs the osint part." in catalogue.line(found[0])
    assert "osint" not in catalogue.index()


def _piped(*arguments: str) -> subprocess.CompletedProcess:
    start = "import sys; from athena.fast_cli import main; sys.exit(main())"
    argv = [sys.executable, "-c", start, *arguments]
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)


def test_help_in_a_pipe_is_an_index_and_the_manual_is_whole():
    short = _piped("--help")
    assert short.returncode == 0
    assert len(short.stdout.encode()) < 1500
    assert "agent find" in short.stdout
    whole = _piped("manual")
    assert whole.returncode == 0
    assert "recon network scope add" in whole.stdout


@pytest.mark.parametrize(
    "arguments", [["agent", "find", "disk"], ["agent", "task"], ["lib", "preflight", "disk"]]
)
def test_what_an_agent_runs_most_stays_light(arguments, tmp_path):
    """Under 25 MiB at its largest, with nothing heavy loaded: these run on old machines."""
    code = (
        "import sys; from athena.fast_cli import main\n"
        "try: main()\n"
        "except SystemExit: pass\n"
        "heavy = {'typer', 'rich', 'textual', 'httpx', 'PIL'} & set(sys.modules)\n"
        "peak = [x for x in open('/proc/self/status') if x.startswith('VmHWM')][0].split()[1]\n"
        "print(peak, *heavy, file=sys.stderr)"
    )
    argv = [sys.executable, "-c", code, *arguments]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "ATHENA_NO_STATS": "1"}
    done = subprocess.run(
        argv, capture_output=True, text=True, timeout=60, check=False, env=env, cwd=tmp_path
    )
    peak, *heavy = done.stderr.splitlines()[-1].split()
    assert not heavy
    assert int(peak) < 25 * 1024


def test_every_command_with_json_has_the_agent_format():
    for found in catalogue.commands():
        assert ("json" in found.formats) == ("agent" in found.formats), found.name


@pytest.mark.parametrize("arguments", [["agent", "find", "disk", "--json"], ["parts"]])
def test_a_format_is_kept(arguments):
    wanted = arguments if "--json" in arguments else [*arguments, "--format", "agent"]
    said = _piped(*wanted).stdout
    if "--json" in wanted:
        assert json.loads(said)["data"][0]["access"] in catalogue.ACCESS
    else:
        assert said.startswith("athena.agent/1 parts status=ok\ndata (untrusted):\n")
