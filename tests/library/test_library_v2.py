"""Library v2: search that meets code names, agents' confirmations that never reveal commands,
worktrees that share their main repository's library only when it really points back, and
libraries and indexes written before this version."""

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from athena.domains.library import format as fmt
from athena.domains.library import index, store
from athena.tools.lib import ops, wire


def cli(*args, cwd):
    done = subprocess.run(
        [sys.executable, "-c", "from athena.fast_cli import main; raise SystemExit(main())", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
    )
    return done.stdout + done.stderr


def test_code_names_paths_and_word_forms_meet():
    assert {"render", "total", "render_total"} <= set(fmt.terms("render_total"))
    assert {"fmt", "0137", "py"} <= set(fmt.terms("plugins/fmt_0137.py"))
    assert {"parse", "date"} <= set(fmt.terms("parseDate"))
    assert fmt.stem("tests") == fmt.stem("testing") == "test"
    assert fmt.stem("class") == "class" and fmt.stem("0137") == "0137"


def test_a_question_finds_notes_by_code_name_and_by_path(project):
    named = ops.record("finding", "render_total truncates cents", summary="uses int()")
    where = ops.record(
        "finding", "Formatter lookup goes through the registry", applies_to=["cfg/registry.toml"]
    )
    ops.record("finding", "Unrelated note about wifi", summary="nothing here")
    assert ops.preflight("the total rendering is off")[0].entry.id == named["id"]
    assert ops.preflight("registry.toml")[0].entry.id == where["id"]


def test_two_other_agents_corroborate_and_the_author_cannot(project, later):
    made = ops.record(
        "attempt",
        "Reloading the driver hangs",
        outcome="dead_end",
        commands=["modprobe -r x"],
        created_by="a1",
    )
    assert ops.confirm([made["id"]], by="a1")["skipped"]
    assert ops.confirm([made["id"]], by="person")["skipped"]
    ops.confirm([made["id"]], by="a2")
    assert not ops.show(made["id"])[0].corroborated
    ops.confirm([made["id"]], by="a3")
    item = ops.show(made["id"])[0]
    assert item.corroborated and item.standing == "corroborated" and not item.trusted
    later(30)
    assert not ops.show(made["id"])[0].expired
    assert ops.preflight("driver reloading hangs")[0].entry.id == made["id"]


def test_a_confirm_from_elsewhere_counts_for_nothing(project):
    made = ops.record("finding", "Ports are read from the config file", created_by="a1")
    item = ops.show(made["id"])[0]
    forged = {"schema": "athena.event/1", "type": "confirm", "target": made["id"], "by": "x"}
    for name in ("x1", "x2"):
        store.append_event(item.library, forged | {"by": name, "nonce": name})
    assert ops.show(made["id"])[0].confirmers == ()


def test_agents_confirmations_never_reveal_commands(project):
    made = ops.record(
        "playbook", "Restart the service safely", commands=["svc restart web"], created_by="a0"
    )
    for name in ("b1", "b2"):
        ops.confirm([made["id"]], by=name)
    assert ops.show(made["id"])[0].corroborated
    listed = cli("lib", "preflight", "restart", "service", "--format", "agent", cwd=project)
    assert "[corroborated playbook]" in listed and "svc restart web" not in listed
    shown = cli("lib", "show", made["id"], "--format", "agent", cwd=project)
    assert "svc restart web" not in shown
    data = json.loads(cli("lib", "show", made["id"], "--json", cwd=project))
    assert "svc restart web" not in json.dumps(data)
    assert "svc restart web" not in cli("lib", "show", made["id"], cwd=project)
    # Only a person's verify shows them.
    ops.verify(made["id"])
    assert "svc restart web" in cli("lib", "show", made["id"], "--format", "agent", cwd=project)
    assert "svc restart web" in cli("lib", "show", made["id"], cwd=project)


def test_an_unverified_note_shows_no_commands_in_plain_text(project):
    made = ops.record(
        "playbook", "Restart the service safely", commands=["svc restart web"], created_by="a0"
    )
    text = cli("lib", "show", made["id"], cwd=project)
    assert "UNVERIFIED" in text and "Restart the service safely" in text
    assert "svc restart web" not in text and "## Commands" not in text
    assert "commands withheld" in text


def test_a_person_can_read_the_commands_before_verifying_them(project, monkeypatch):
    made = ops.record("playbook", "Restart it safely", commands=["svc restart web"])
    item, links = ops.show(made["id"])
    text = wire.entry_text(item, links, person=True)
    assert "svc restart web" in text and "Nobody has checked this" in text
    for terminal, agent_name, expected in (
        (True, "", True),
        (True, "x", False),
        (False, "", False),
    ):
        monkeypatch.setattr(wire.sys.stdout, "isatty", lambda value=terminal: value, raising=False)
        monkeypatch.setattr(wire.board, "known_agent", lambda value=agent_name: value)
        assert wire._person_reading() is expected


def test_a_confirm_from_the_command_line_is_recorded(project):
    made = ops.record("finding", "Cache keys ignore the locale", created_by="a0")
    out = cli("lib", "confirm", made["id"], "--by", "b1", "--format", "agent", cwd=project)
    assert f"confirmed {made['id']}" in out
    assert ops.show(made["id"])[0].confirmers == ("b1",)


def test_entries_made_in_the_same_instant_are_all_found(project):
    ids = [ops.record("finding", f"Quick note number {n} about sockets")["id"] for n in range(5)]
    ops.preflight("sockets")
    more = [
        ops.record("finding", f"Quick note {n} on sockets again", force=True)["id"]
        for n in range(5)
    ]
    found = {item.entry.id for item in ops.query("sockets", limit=20)}
    assert set(ids) | set(more) <= found


def test_a_worktree_shares_the_library(project, git):
    made = ops.record("finding", "Shared between worktrees", scope="project")
    tree = project.parent / "tree"
    git(project, "worktree", "add", "-q", str(tree))
    out = cli("lib", "preflight", "shared", "worktrees", "--format", "agent", cwd=tree)
    assert made["id"] in out
    there = cli(
        "lib",
        "record",
        "finding",
        "From the worktree",
        "--scope",
        "project",
        "--format",
        "agent",
        cwd=tree,
    )
    assert "recorded" in there and (project / ".athena" / "library").is_dir()
    assert (
        json.loads(cli("lib", "status", "--json", cwd=project))["data"]["scopes"]["project"][
            "entries"
        ]
        == 2
    )


def test_a_folder_that_only_claims_to_be_a_trusted_worktree_gains_nothing(project, tmp_path, git):
    secret = ops.record("finding", "Project secret layout note", scope="project")
    assert ops.query("secret layout", repo=str(project))[0].entry.id == secret["id"]
    # The folder's .git file names the project's worktree record, which doesn't exist.
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / ".git").write_text(f"gitdir: {project}/.git/worktrees/fake\n")
    assert store.main_repo(fake) == fake
    assert ops.query("secret layout", repo=str(fake)) == []
    # A real worktree record that names another folder doesn't count either.
    git(project, "worktree", "add", "-q", str(tmp_path / "tree"))
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    (decoy / ".git").write_text(f"gitdir: {project}/.git/worktrees/tree\n")
    assert store.main_repo(decoy) == decoy
    assert ops.query("secret layout", repo=str(decoy)) == []


def test_a_real_worktree_is_its_main_repository(project, tmp_path, git):
    git(project, "worktree", "add", "-q", str(tmp_path / "tree"))
    assert store.main_repo(tmp_path / "tree") == project.resolve()
    assert store.main_repo(project) == project


def test_a_personal_note_from_another_repository_counts_for_less(
    project, tmp_path, git, monkeypatch
):
    ops.record("finding", "Wifi driver hangs on resume", summary="reload it")
    other = tmp_path / "other"
    other.mkdir()
    git(other, "init", "-q", "-b", "main")
    git(other, "commit", "-q", "--allow-empty", "-m", "first")
    monkeypatch.chdir(other)
    mine = ops.record("finding", "Wifi driver hangs on resume", summary="reload it", force=True)
    assert ops.query("wifi driver hangs")[0].entry.id == mine["id"]


def test_a_note_from_a_worktree_is_tagged_with_its_main_repository(project, tmp_path, git):
    git(project, "worktree", "add", "-q", str(tmp_path / "tree"))
    made = ops.record("finding", "Worktree personal note", repo=str(tmp_path / "tree"))
    assert "repo:project" in ops.show(made["id"])[0].entry.tags


def test_an_index_in_the_old_format_is_rebuilt(project):
    made = ops.record("finding", "Wifi driver hangs on resume", summary="reload it")
    path = index.database(store.personal())
    path.parent.mkdir(parents=True, exist_ok=True)
    for name in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
        name.unlink(missing_ok=True)
    old = (
        "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)",
        "CREATE TABLE meta_files(relpath TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER,"
        " id TEXT, reason TEXT)",
        "CREATE TABLE meta_events(relpath TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER,"
        " reason TEXT)",
        "CREATE TABLE events(relpath TEXT, data TEXT)",
        "CREATE TABLE entry_links(src TEXT, rel TEXT, dst TEXT, relpath TEXT)",
        "CREATE VIRTUAL TABLE fts USING fts5(relpath UNINDEXED, title, tags, avoid, body,"
        " tokenize=\"unicode61 tokenchars '_'\")",
    )
    db = sqlite3.connect(path)
    for statement in old:
        db.execute(statement)
    db.execute("INSERT INTO meta VALUES('version', '1')")
    db.commit()
    db.close()
    assert [item.entry.id for item in ops.query("resume")] == [made["id"]]
    db = sqlite3.connect(path)
    assert db.execute("SELECT value FROM meta WHERE key='version'").fetchone()[0] == index.VERSION
    db.close()


def test_a_library_written_before_opens_unchanged(project):
    """Files an older version wrote are read as they were: an archive from another writer still
    takes an unchecked note out of the search."""
    kept = ops.record(
        "finding", "Wifi driver hangs on resume", summary="reload it", scope="project"
    )
    gone = ops.record(
        "finding", "Wifi module drops packets", summary="after suspend", scope="project"
    )
    line = {
        "schema": "athena.event/1",
        "type": "archive",
        "target": gone["id"],
        "at": fmt.timestamp(),
        "nonce": "0a0b0c0d",
    }
    events = project / ".athena" / "library" / "events"
    events.mkdir(parents=True, exist_ok=True)
    (events / "2027-01--oldwriter.jsonl").write_text(json.dumps(line) + "\n")
    assert [item.entry.id for item in ops.query("wifi")] == [kept["id"]]
