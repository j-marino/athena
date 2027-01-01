"""Nothing in a library can vouch for itself."""

import shutil
import subprocess

import pytest

from athena.core import settings, ssh_sign
from athena.domains.library import format as fmt
from athena.domains.library import state, store, trust
from athena.tools.lib import ops


def item(entry_id, start, verifier=ssh_sign.verify_trust):
    view = state.View(state.visible(start)[0], start, verifier)
    return view.find(entry_id)


def unsigned_event(kind, target):
    return trust.new_event(kind, target, replacement="A-ffffffffffff")


def test_line_endings_do_not_change_the_hash():
    assert fmt.lf_sha256(b"a\r\nb\r\n") == fmt.lf_sha256(b"a\nb\n") != fmt.lf_sha256(b"a\nb")


def test_a_checked_entry_stays_checked_with_windows_line_endings(project):
    made = ops.record("finding", "Line endings", summary="one\ntwo")
    ops.verify(made["id"])
    path = next(store.personal().root.rglob(f"*{made['id']}.md"))
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    assert item(made["id"], project).trusted
    path.write_bytes(path.read_bytes() + b"more")
    assert not item(made["id"], project).trusted


def test_a_status_in_the_file_is_ignored(project, write_entry):
    write_entry(
        store.personal().root, "A-000000000001", status="verified", trusted=True, scope="personal"
    )
    found = item("A-000000000001", project)
    assert found and not found.trusted


@pytest.mark.parametrize("kind", ["archive", "supersede", "demote"])
def test_unsigned_events_cannot_touch_a_checked_entry(project, kind):
    made = ops.record("attempt", "Restart the daemon", outcome="dead_end", avoid="Do not")
    library = store.personal()
    store.append_event(library, unsigned_event(kind, made["id"]))
    store.append_event(library, unsigned_event(kind, made["id"]))
    before = item(made["id"], project)
    # Before anyone checked it, they count, except towards review.
    assert before.active is (kind == "demote") and before.demotes == 0
    ops.verify(made["id"])
    after = item(made["id"], project)
    assert after.trusted and after.active and after.demotes == 0 and after.for_preflight


def test_demoting_here_twice_asks_for_review(project):
    made = ops.record("attempt", "Restart the daemon", outcome="dead_end", avoid="Do not")
    ops.verify(made["id"])
    ops.demote(made["id"], "did not hold")
    assert item(made["id"], project).for_preflight
    ops.demote(made["id"], "did not hold")
    found = item(made["id"], project)
    assert found.demotes == 2 and found.needs_review and not found.for_preflight
    assert ops.preflight("restart daemon") == []


def test_replacing_a_checked_entry_waits_for_a_person(project):
    old = ops.record("decision", "Use ruff for formatting", summary="Ruff formats the code")
    ops.verify(old["id"])
    new = ops.record("decision", "Use black now", summary="Black", supersedes=old["id"])
    assert new["supersede_waits_for_verify"] and item(old["id"], project).active
    ops.verify(new["id"])
    assert item(old["id"], project).superseded


def test_a_cloned_library_is_hidden_until_trusted(project, capsys, write_entry):
    root = project / ".athena" / "library"
    write_entry(root, "P-000000000002", "playbook", probe_argv=["ss", "-H", "-tuln"])
    assert ops.query("wifi driver") == [] and ops.preflight("wifi driver") == []
    assert ops.status()["hidden_project"] == str(project) and ops.status()["scopes"] == {}
    with pytest.raises(ops.LibError, match="lib trust"):
        ops.record("finding", "Something", scope="project")
    assert ops.trust_project()["entries"] == 1
    assert (store.state_folder() / "repos.json").stat().st_mode & 0o777 == 0o600
    (found,) = ops.query("wifi driver")
    assert not found.trusted

    from athena.tools.lib import wire

    for command, args in (("show", {"entry_id": found.entry.id}), ("query", {"terms": "wifi"})):
        assert wire.execute(command, args, fmt_name="agent") == 0
        text = capsys.readouterr().out
        before, _, data = text.partition("data (untrusted):")
        assert "rm -rf" not in text and "wifi driver" not in before and "wifi driver" in data
    assert wire.execute("show", {"entry_id": found.entry.id}, as_json=True) == 0
    assert "rm -rf" not in capsys.readouterr().out

    done = ops.verify(found.entry.id)
    assert done["probe"] is not None and done["item"].trusted
    assert wire.execute("show", {"entry_id": found.entry.id}, fmt_name="agent") == 0
    text = capsys.readouterr().out
    assert "try [person]: rm -rf ./build" in text and "untrusted" not in text


def test_a_probe_off_the_list_is_never_run(project, monkeypatch):
    from athena.safety import probe

    monkeypatch.setattr(probe, "run", lambda *a: pytest.fail("It ran"))
    made = ops.record("finding", "Sneaky", probe_argv=["touch", "x"])
    assert ops.verify(made["id"])["probe"] == {
        "ran": False,
        "reason": "not on Athena's read-only list",
    }


def test_trust_is_for_this_repository(project, tmp_path):
    ops.record("finding", "Mine from the start", scope="project")
    assert trust.repo_trusted(project)
    shutil.rmtree(project / ".git")
    subprocess.run(["git", "init", "-q"], cwd=project, check=True)
    assert not trust.repo_trusted(project)


def test_a_folder_without_commits_can_be_trusted(tmp_path, monkeypatch, write_entry):
    folder = tmp_path / "fresh"
    write_entry(folder / ".athena" / "library")
    monkeypatch.chdir(folder)
    ops.trust_project()
    assert trust.repo_trusted(folder) and len(ops.query("wifi")) == 1


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="no ssh-keygen")
def test_signed_trust_and_events_work_on_another_machine(project, tmp_path, monkeypatch):
    key = tmp_path / "key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key)], check=True
    )
    made = ops.record("attempt", "Restart the daemon", outcome="dead_end", avoid="Do not")
    ops.verify(made["id"], sign=str(key))
    sha = item(made["id"], project).sha
    (signature,) = [
        row["sig"]
        for path in (store.personal().root / "events").glob("trust--*.jsonl")
        for row in store.read_lines(path)
    ]
    assert not ssh_sign.verify_trust(made["id"], sha, signature), "nobody is accepted yet"
    settings.config_dir().mkdir(parents=True, exist_ok=True)
    public = key.with_suffix(".pub").read_text().split()[:2]
    ssh_sign.allowed_signers().write_text(f"me {' '.join(public)}\n")
    assert ssh_sign.verify_trust(made["id"], sha, signature)
    assert not ssh_sign.verify_trust(made["id"], "0" * 64, signature)

    # Another machine has the files and allowed_signers, but not this one's ledger.
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "other"))
    assert item(made["id"], project).trusted
    assert not item(made["id"], project, verifier=None).trusted
    ops.demote(made["id"], sign=str(key))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "third"))
    assert item(made["id"], project).demotes == 1
