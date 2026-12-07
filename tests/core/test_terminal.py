import os
import pty
import select
import shutil
import time

import pytest

from athena.core import terminal
from athena.core.terminal import Command, TerminalError, Watcher


def write(*records):
    folder = terminal.runtime_dir()
    with open(folder / "commands", "a") as output:
        for shell, code, cwd, text in records:
            output.write(f"{shell}\x1f{code}\x1f{cwd}\x1f{text}\x1e")


def test_commands_are_read_once_and_secrets_hidden():
    with Watcher() as watcher:
        write(("1", 0, "/tmp", "echo hi"), ("1", 1, "/tmp", "curl -u admin:pa55@x http://a:pw@h/"))
        first = watcher.read()
        assert [c.text for c in first] == ["echo hi", "curl -u admin:pa55@x http://a:••••@h/"]
        assert first[1].failed and watcher.read() == []


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("mysql -u root -phunter2 db", "mysql -u root -p•••• db"),
        ("export API_TOKEN=abc123", "export API_TOKEN=••••"),
        ("tool --password=x --user=y", "tool --password=•••• --user=y"),
        ("curl -H 'Authorization: Bearer abc.def'", "curl -H 'Authorization: Bearer ••••"),
        ("sshpass -p secret ssh host", "sshpass -p •••• ssh host"),
    ],
)
def test_secrets_are_redacted(raw, shown):
    assert terminal.redact(raw) == shown


def test_the_marker_only_exists_while_someone_watches():
    folder = terminal.runtime_dir()
    with Watcher():
        assert (folder / "on").exists()
        with Watcher():
            pass
        assert (folder / "on").exists()  # The other watcher is still running.
    assert not (folder / "on").exists() and not (folder / "commands").exists()


def test_a_folder_others_can_read_is_refused():
    folder = terminal.runtime_dir()
    folder.mkdir(mode=0o700)
    os.chmod(folder, 0o755)
    with pytest.raises(TerminalError, match="private"):
        Watcher().__enter__()


def test_without_a_runtime_folder_nothing_is_watched(monkeypatch):
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    with pytest.raises(TerminalError, match="XDG_RUNTIME_DIR"):
        Watcher()


def test_install_and_uninstall_keep_the_rest_of_your_startup_file():
    rc = terminal.RC_FILES["zsh"].expanduser()
    rc.parent.mkdir(parents=True, exist_ok=True)
    rc.write_text("alias ll='ls -l'\n")
    terminal.install("zsh")
    terminal.install("zsh")  # Twice is harmless.
    assert rc.read_text().count(terminal.RC_MARKER) == 1
    assert terminal.installed_shells() == ["zsh"]
    terminal.uninstall("zsh")
    assert rc.read_text() == "alias ll='ls -l'\n" and terminal.installed_shells() == []


SHELLS = {
    "zsh": ["zsh", "-f", "-i"],
    "bash": ["bash", "--norc", "--noprofile", "-i"],
    "fish": ["fish", "--no-config", "-i"],
}


def drive(argv, lines):
    pid, fd = pty.fork()
    if pid == 0:
        env = {**os.environ, "TERM": "dumb", "PATH": "/usr/bin:/bin"}
        os.execvpe(argv[0], argv, env)

    def send(text):
        os.write(fd, text.encode())
        time.sleep(0.5)
        while select.select([fd], [], [], 0.1)[0]:
            try:
                os.read(fd, 65536)
            except OSError:
                break

    for line in [*lines, "exit"]:
        send(line + "\n")
    os.waitpid(pid, 0)


@pytest.mark.parametrize("shell", list(SHELLS))
def test_the_hook_sends_commands_from_a_real_shell(shell, tmp_path):
    if shutil.which(shell) is None:
        pytest.skip(f"{shell} isn't installed")
    hook = tmp_path / f"hook.{shell}"
    hook.write_text(terminal.hook(shell))
    setup = [f"source {hook}"] + (["set -o history"] if shell == "bash" else [])
    with Watcher() as watcher:
        drive(SHELLS[shell], [*setup, "echo hello", "false", " echo skipped", "cd /"])
        got = [(c.exit_code, c.folder, c.text) for c in watcher.read()]
    assert any(text == "echo hello" and code == 0 for code, _f, text in got)
    assert any(text == "false" and code == 1 for code, _f, text in got)
    assert any(text == "cd /" and folder == "/" for _c, folder, text in got)
    assert not any("skipped" in text for _c, _f, text in got)


def test_the_hook_sends_nothing_while_nobody_watches(tmp_path):
    if shutil.which("zsh") is None:
        pytest.skip("zsh isn't installed")
    hook = tmp_path / "hook.zsh"
    hook.write_text(terminal.hook("zsh"))
    terminal.runtime_dir().mkdir(mode=0o700)
    drive(SHELLS["zsh"], [f"source {hook}", "echo nobody-watching"])
    assert not (terminal.runtime_dir() / "commands").exists()


def test_parse_ignores_damaged_records():
    assert terminal._parse("only\x1ftwo") is None
    assert terminal._parse("1\x1fx\x1f/\x1fls") == Command("1", 0, "/", "ls")
