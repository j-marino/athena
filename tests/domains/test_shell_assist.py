"""The Linux part's ideas for ordinary commands that fail."""

import os
import subprocess
from pathlib import Path

import pytest

from athena.core import cli_assist, distro, settings
from athena.core.terminal import Command
from athena.domains.shell import assist

FEDORA = 'NAME="Fedora Linux"\nID=fedora\nPRETTY_NAME="Fedora Linux 45"\n'


@pytest.fixture(autouse=True)
def fedora(tmp_path, monkeypatch):
    release = tmp_path / "os-release"
    release.write_text(FEDORA)
    monkeypatch.setattr(distro, "OS_RELEASE", (release,))
    return release


def run(text, code=1, folder="/tmp"):
    return cli_assist.suggest(Command("1", code, str(folder), text))


def linux(text, code=1, folder="/tmp"):
    words = cli_assist._words(text)
    files = cli_assist._files(Command("1", code, str(folder), text), words)
    return assist.on_command(
        Command("1", code, str(folder), text), words, Path(words[0]).name, files, set()
    )


def payloads(items):
    return [item.payload for item in items]


# ---- not found


def test_a_missing_command_gets_a_package_search_for_this_distro(fedora):
    [find] = linux("nosuchtool-x", 127)
    assert find.payload == "dnf provides '*/bin/nosuchtool-x'"
    assert "127" in find.preview
    fedora.write_text("ID=ubuntu\nID_LIKE=debian\n")
    assert linux("nosuchtool-x", 127)[0].payload.startswith("apt-file search")
    fedora.write_text("ID=arch\n")
    assert linux("nosuchtool-x", 127)[0].payload == "pacman -F nosuchtool-x"
    fedora.write_text("ID=opensuse-tumbleweed\nID_LIKE=suse opensuse\n")
    assert (
        linux("nosuchtool-x", 127)[0].payload == "zypper search --file-list /usr/bin/nosuchtool-x"
    )


def test_an_unknown_distro_gets_no_made_up_command(fedora):
    fedora.write_text("ID=plan9\n")
    assert linux("nosuchtool-x", 127) == []


def test_a_typing_slip_suggests_the_real_command(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").write_text("")
    monkeypatch.setenv("PATH", str(bin_dir))
    (bin_dir / "top").write_text("")
    (bin_dir / "git").write_text("")
    first = linux("pyhton3 x.py", 127)[0]
    assert first.title == "Did you mean python3?" and first.payload == "python3"
    assert linux("gti status", 127)[0].payload == "git"
    assert all(i.payload != "top" for i in linux("htop", 127)), "htop is a different program."


def test_tar_without_f_uses_your_file_name():
    assert linux("tar xz backup.tgz", 2)[0].payload == "tar -xf backup.tgz"


# ---- running a file


def test_a_file_without_the_execute_bit(tmp_path):
    script = tmp_path / "go.sh"
    script.write_text("echo hi\n")
    [item] = linux("./go.sh", 126, tmp_path)
    assert item.payload == "ls -l ./go.sh && chmod u+x ./go.sh"
    assert "126" in item.preview and "trust" in item.preview


def test_windows_line_endings_on_the_first_line(tmp_path):
    script = tmp_path / "go.sh"
    script.write_bytes(b"#!/bin/bash\r\necho hi\r\n")
    script.chmod(0o755)
    [item] = linux("./go.sh", 127, tmp_path)
    assert item.title == "go.sh has Windows line endings"
    assert item.payload == "sed -i 's/\\r$//' ./go.sh"


def test_a_missing_interpreter(tmp_path):
    script = tmp_path / "go.sh"
    script.write_text("#!/nowhere/python9\nprint(1)\n")
    script.chmod(0o755)
    [item] = linux("./go.sh", 126, tmp_path)
    assert "/nowhere/python9" in item.title and item.payload == "head -n 1 ./go.sh"


def test_a_folder_is_not_a_program(tmp_path):
    (tmp_path / "site").mkdir()
    [item] = linux("./site", 126, tmp_path)
    assert item.payload == "cd ./site"


def test_running_a_file_that_worked_says_nothing(tmp_path):
    script = tmp_path / "go.sh"
    script.write_text("echo hi\n")
    assert linux("./go.sh", 0, tmp_path) == []


# ---- permissions


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_a_file_you_cannot_read(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("x")
    secret.chmod(0o000)
    [item] = linux("cat secret.txt", 1, tmp_path)
    assert item.title == "You can't read secret.txt"
    assert item.payload.startswith("ls -ld ") and "namei -l" in item.payload
    assert "sudo" not in item.preview, "It's your own file, so root isn't the answer."


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write everything")
def test_sudo_with_a_redirect_explains_tee(tmp_path):
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o555)
    try:
        [item] = linux("sudo echo 1 > locked/flag", 1, tmp_path)
        assert item.payload == "echo 1 | sudo tee locked/flag"
        assert ">>" not in item.preview
        [append] = linux("echo 1 >> locked/flag", 1, tmp_path)
        assert append.payload == "echo 1 | sudo tee -a locked/flag"
    finally:
        locked.chmod(0o755)


def test_a_writable_redirect_says_nothing(tmp_path):
    assert linux("echo 1 > out.txt", 1, tmp_path) == []


# ---- systemctl


def test_a_service_that_failed_to_start():
    items = linux("sudo systemctl start nginx", 1)
    assert payloads(items) == ["systemctl status nginx", "journalctl -xeu nginx"]
    assert all(item.preview for item in items)


def test_a_user_service_keeps_user():
    items = linux("systemctl --user restart pipewire", 1)
    assert payloads(items) == [
        "systemctl --user status pipewire",
        "journalctl --user -xeu pipewire",
    ]


def test_an_unknown_unit():
    [item] = linux("systemctl start ngnix", 5)
    assert item.payload == "systemctl list-unit-files '*ngnix*'"


def test_access_denied_without_sudo():
    items = linux("systemctl start nginx", 4)
    assert items[0].payload == "sudo systemctl start nginx"
    assert linux("sudo systemctl start nginx", 4)[0].payload == "systemctl status nginx"


def test_a_service_that_started_says_nothing():
    assert linux("systemctl start nginx", 0) == []


# ---- ssh


def test_ssh_failing_itself_gets_verbose_and_the_host_key():
    items = linux("ssh -p 2222 me@box.example", 255)
    assert payloads(items) == ["ssh -v me@box.example", "ssh-keygen -R box.example"]
    assert items[1].confidence == "low", "It's only possibly the cause."


def test_an_ssh_remote_command_failing_is_not_ssh_failing():
    assert linux("ssh box false", 1) == []


def test_a_key_others_can_read(tmp_path):
    key = tmp_path / "id_test"
    key.write_text("key")
    key.chmod(0o644)
    items = linux(f"ssh -i {key} box", 255, tmp_path)
    assert items[0].payload == f"chmod 600 {key}"
    key.chmod(0o600)
    assert all("chmod" not in item.payload for item in linux(f"ssh -i {key} box", 255, tmp_path))


# ---- tar


def test_tar_without_f():
    [item] = linux("tar -xz archive.tgz", 2)
    assert "-f" in item.title and item.payload == "tar -xf archive.tgz"


def test_tar_on_a_zip_or_a_web_page(tmp_path):
    (tmp_path / "a.tar.gz").write_bytes(b"PK\x03\x04" + b"\x00" * 30)
    [item] = linux("tar -xzf a.tar.gz", 2, tmp_path)
    assert item.payload == "unzip -l a.tar.gz"
    (tmp_path / "b.tgz").write_text("<!DOCTYPE html><html>Sign in</html>")
    [page] = linux("tar xf b.tgz", 2, tmp_path)
    assert "web page" in page.title
    (tmp_path / "c.tar").write_bytes(b"")
    [empty] = linux("tar -xf c.tar", 2, tmp_path)
    assert empty.title == "c.tar is empty"


def test_tar_create_with_nothing_to_add():
    [item] = linux("tar -czf backup.tar.gz", 2)
    assert item.payload == "tar -czf backup.tar.gz FOLDER"


# ---- git


def git(folder, *args):
    subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True)


def test_git_outside_a_repository(tmp_path):
    [item] = linux("git status", 128, tmp_path)
    assert item.title == "This folder isn't in a git repository"


@pytest.fixture
def repo(tmp_path):
    if subprocess.run(["git", "--version"], capture_output=True).returncode:
        pytest.skip("needs git")
    folder = tmp_path / "repo"
    folder.mkdir()
    git(folder, "init", "-q", "-b", "main")
    return folder


def test_git_commit_without_an_identity(repo, monkeypatch):
    monkeypatch.delenv("GIT_AUTHOR_EMAIL", raising=False)
    monkeypatch.delenv("EMAIL", raising=False)
    [item] = linux("git commit -m x", 128, repo)
    assert "user.email" in item.payload
    git(repo, "config", "user.email", "me@example.com")
    [other] = linux("git commit -m x", 1, repo)
    assert other.payload == "git status" and other.confidence == "low"


def test_git_push_without_an_upstream(repo):
    items = linux("git push", 128, repo)
    assert payloads(items)[0] == "git push -u origin HEAD"
    git(repo, "config", "branch.main.remote", "origin")
    git(repo, "config", "branch.main.merge", "refs/heads/main")
    assert payloads(linux("git push", 1, repo)) == ["git pull --rebase && git push"]


def test_a_merge_in_progress(repo):
    (repo / ".git" / "MERGE_HEAD").write_text("0" * 40)
    items = linux("git pull", 1, repo)
    assert items[0].title == "A merge is still in progress"


def test_git_clone_into_a_folder_that_is_there(tmp_path):
    (tmp_path / "athena").mkdir()
    (tmp_path / "athena" / "x").write_text("x")
    [item] = linux("git clone https://example.test/me/athena.git", 128, tmp_path)
    assert item.payload == "git clone https://example.test/me/athena.git athena-2"
    [ssh] = linux("git clone git@example.test:me/other.git", 128, tmp_path)
    assert ssh.payload == "ssh -T git@example.test"


# ---- the switch, and the engine


def test_every_idea_explains_itself_with_a_command(tmp_path):
    cases = [
        ("nosuchtool-x", 127),
        ("systemctl start nginx", 4),
        ("ssh box", 255),
        ("tar -xz a", 2),
        ("git status", 128),
    ]
    for text, code in cases:
        for item in linux(text, code, tmp_path):
            assert item.payload and len(item.preview) > 40, item.title


def test_a_part_can_be_turned_off():
    assert "linux" in cli_assist.idea_parts() and "ctf" in cli_assist.idea_parts()
    # CTF ideas start off, and Linux ideas start on.
    assert cli_assist.ideas_off() == {"ctf"}
    assert run("curl http://c.test/", 0) == []
    cli_assist.set_ideas("ctf", True)
    assert settings.get(cli_assist.ON_SETTING) == ["ctf"]
    assert any(i.payload.startswith("athena web") for i in run("curl http://c.test/", 0))
    cli_assist.set_ideas("ctf", False)
    assert settings.get(cli_assist.OFF_SETTING) == ["ctf"]
    assert run("curl http://c.test/", 0) == []
    assert run("systemctl start nginx")[0].payload == "systemctl status nginx"
    cli_assist.set_ideas("ctf", True)
    assert cli_assist.ideas_off() == set()


def test_still_at_most_three_ideas(tmp_path):
    assert len(run("ssh -i nokey box", 255)) <= cli_assist.MAX_SUGGESTIONS
    assert len(run("binwalk x.bin", 127)) <= cli_assist.MAX_SUGGESTIONS


def test_nothing_here_runs_anything():
    text = Path(assist.__file__).read_text()
    assert "subprocess" not in text and "os.system" not in text
    assert all(not item.runs for item in run("./nothing.sh", 126))
