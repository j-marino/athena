"""Ranking, syncing, hints and the short output agents read."""

import json
import subprocess
import sys

from athena.contract import Check, Report
from athena.core import agent_output
from athena.domains.library import format as fmt
from athena.domains.library import rank, store
from athena.tools.lib import ops


def test_a_word_in_every_entry_still_counts_and_boosts_still_help():
    assert rank.idf(10, 10) > 0 and rank.idf(1, 1) > 0
    base = {
        "scope": "personal",
        "tags": (),
        "applies_to": (),
        "anchors": (),
        "supersedes": (),
        "related": (),
        "probe_argv": (),
        "created_at": fmt.timestamp(),
        "created_by": "t",
        "body": "",
        "title": "wifi trouble",
    }
    plain = fmt.Entry(id="F-1", kind="finding", outcome="", **base)
    dead = fmt.Entry(id="A-1", kind="attempt", outcome="dead_end", **base)
    one, two, three = rank.scores(["wifi"], [plain, dead, dead], 3, {"wifi": 3}, set(), [0, 0, 1])
    assert 0 < one < two and 0 < three < two


def test_small_corpus_search_ranks_the_title_first(project):
    low = ops.record("finding", "Something else", summary="a note mentioning wifi once")
    high = ops.record("finding", "wifi drops", summary="after suspend")
    assert [item.entry.id for item in ops.query("wifi")] == [high["id"], low["id"]]
    # "DROP" is a word now, stemmed to "drop", and a note says "drops": punctuation stays nothing.
    assert ops.query("!!") == [] and ops.query('"; TRUNCATE') == []


def test_preflight_without_words_gives_checked_dead_ends(project):
    made = ops.record("attempt", "Never this", outcome="dead_end", avoid="No")
    assert ops.preflight("") == []
    ops.verify(made["id"])
    assert [item.entry.id for item in ops.preflight("?")] == [made["id"]]


def test_sync_uses_a_bare_repository_and_leaves_the_project_alone(
    project, tmp_path, monkeypatch, git
):
    bare = tmp_path / "bare.git"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(bare))
    ops.record("finding", "In the project", scope="project")
    first = ops.record("finding", "Mine to share")
    done = ops.sync([str(bare)])
    assert done["committed"] and done["remotes"][0]["status"] == "synced", done
    assert "?? .athena/" in git(project, "status", "--porcelain")
    assert git(project, "log", "--oneline").count("\n") == 1
    listed = git(bare, "ls-tree", "-r", "--name-only", "main")
    assert first["id"] in listed and ".gitattributes" in listed and "AGENTS_INDEX" not in listed

    # A second machine, then back to the first.
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "second"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "second-state"))
    second = ops.record("finding", "From the other machine", summary="different words")
    assert ops.sync([str(bare)])["remotes"][0]["status"] == "synced"
    listed = git(bare, "ls-tree", "-r", "--name-only", "main")
    assert first["id"] in listed and second["id"] in listed
    assert list(store.personal().root.rglob(f"*{first['id']}.md"))


def test_dead_ends_are_added_to_other_reports(project):
    made = ops.record(
        "attempt", "Restarting does not help", outcome="dead_end", avoid="Skip it", tags=["system"]
    )
    report = Report("system", "boot", "ok", {}, checks=(Check("x", "ran"),))
    assert "avoid [" not in agent_output.emit_report(report, fmt="agent")
    ops.verify(made["id"])
    text = agent_output.emit_report(report, fmt="agent")
    assert f"avoid [{made['id']}]: Restarting does not help — Skip it" in text


def test_output_stays_within_its_limits(project, capsys):
    from athena.tools.lib import wire

    for number in range(6):
        made = ops.record(
            "attempt",
            f"wifi attempt {number}",
            summary="long words " * 300,
            avoid="never " * 300,
            force=True,
        )
        if number % 2:
            ops.verify(made["id"])
    assert wire.execute("preflight", {"task": "wifi"}, fmt_name="agent") == 0
    assert len(capsys.readouterr().out.encode()) <= 1200
    assert wire.execute("show", {"entry_id": made["id"]}, fmt_name="agent") == 0
    assert len(capsys.readouterr().out.encode()) <= 4000


def test_the_fast_path_loads_no_interface_libraries(tmp_path):
    code = (
        "import sys\nfrom athena.fast_cli import main\n"
        "sys.argv = ['athena', 'lib', *sys.argv[1:]]\ncode = main()\n"
        "print(sorted({'typer', 'rich', 'textual'} & set(sys.modules)), file=sys.stderr)\n"
        "raise SystemExit(code)"
    )

    def launch(*arguments):
        return subprocess.run(
            [sys.executable, "-c", code, *arguments],
            capture_output=True,
            text=True,
            cwd=tmp_path,
            timeout=60,
        )

    done = launch("preflight", "anything", "--format", "agent")
    assert done.returncode == 0 and done.stderr.strip() == "[]", done.stderr
    assert done.stdout == "athena.agent/1 lib preflight hits=0\n" and len(done.stdout) <= 45
    done = launch("record", "playbook", "Do it", "--command", "ls -l", "--json")
    assert done.returncode == 0 and done.stderr.strip() == "[]", done.stdout + done.stderr
    assert json.loads(done.stdout)["data"]["id"].startswith("P-")


def test_the_full_cli_does_the_same(project):
    from typer.testing import CliRunner

    from athena.cli import build_app
    from athena.core.registry import discover

    app = build_app(discover())
    runner = CliRunner()
    made = runner.invoke(
        app, ["lib", "record", "playbook", "Check ports", "--command", "ss -tuln", "--json"]
    )
    assert made.exit_code == 0, made.output
    entry_id = json.loads(made.stdout)["data"]["id"]
    for arguments in (
        ["preflight", "check", "ports"],
        ["query", "ports"],
        ["show", entry_id],
        ["verify", entry_id],
        ["demote", entry_id],
        ["gc"],
        ["status"],
        ["sync"],
    ):
        result = runner.invoke(app, ["lib", *arguments, "--format", "agent"])
        assert result.exit_code == 0, (arguments, result.output)
        assert result.stdout.startswith("athena.agent/1 lib "), result.stdout
    failed = runner.invoke(app, ["lib", "show", "A-000000000000", "--json"])
    assert failed.exit_code == 1 and json.loads(failed.stdout)["status"] == "error"
