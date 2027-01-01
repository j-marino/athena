from pathlib import Path

import pytest

from athena.core import cli_assist, distro, history, recipes, sandbox
from athena.core.suggestion import Suggestion
from athena.core.terminal import Command


def run(text, code=0, folder="/tmp", session=None):
    return cli_assist.suggest(Command("1", code, folder, text), session)


def titles(items):
    return [item.title for item in items]


@pytest.fixture(autouse=True)
def ctf_ideas_on():
    """CTF ideas start off. These tests are about them, so they turn them on, as a person would."""
    cli_assist.set_ideas("ctf", True)


@pytest.fixture
def on_fedora(tmp_path, monkeypatch):
    release = tmp_path / "os-release"
    release.write_text("ID=fedora\n")
    monkeypatch.setattr(distro, "OS_RELEASE", (release,))
    return release


def test_a_missing_tool_gets_an_install_command(on_fedora):
    [install, *_] = run("binwalk x.bin", 127)
    assert install.payload == "sudo dnf install binwalk"
    assert run("nosuchtool-x", 127)[0].payload.startswith("dnf provides")


def test_install_commands_follow_the_distro(on_fedora):
    on_fedora.write_text("ID=ubuntu\nID_LIKE=debian\n")
    assert run("exiftool a.jpg", 127)[0].payload == "sudo apt install libimage-exiftool-perl"
    on_fedora.write_text("ID=arch\n")
    assert run("tshark -r a.pcap", 127)[0].payload == "sudo pacman -S wireshark-cli"
    on_fedora.write_text('ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n')
    assert run("xxd a.bin", 127)[0].payload == "sudo zypper install xxd"


def test_a_package_that_does_not_exist_is_never_named(on_fedora):
    """Fedora's john has no zip2john, so it mustn't say dnf install john."""
    [first, *_] = run("zip2john a.zip", 127)
    assert "dnf install" not in first.payload and "openwall" in first.payload
    on_fedora.write_text("ID=rocky\nID_LIKE=rhel centos fedora\n")
    assert all("install binwalk" not in i.payload for i in run("binwalk x.bin", 127))
    assert "dnf provides '*/bin/binwalk'" in [i.payload for i in run("binwalk x.bin", 127)]


def test_without_the_linux_ideas_ctf_still_finds_the_package(on_fedora):
    cli_assist.set_ideas("linux", False)
    assert run("nosuchtool-x", 127)[0].payload == "dnf provides '*/bin/nosuchtool-x'"


def test_a_failed_steghide_suggests_stegseek(monkeypatch):
    # Without this, a machine lacking steghide gets an install hint ahead of the suggestion.
    monkeypatch.setattr("shutil.which", lambda name, *_a, **_k: f"/usr/bin/{name}")
    items = run("steghide extract -sf pic.jpg", 1)
    assert items[0].payload.startswith("stegseek pic.jpg")
    assert run("steghide extract -sf pic.jpg", 0) == []


def test_a_failed_unzip_suggests_cracking_it():
    [crack] = run("unzip secret.zip", 82)
    assert "zip2john secret.zip" in crack.payload and "john --show" in crack.payload


def test_web_and_service_commands():
    assert "athena web inspect http://c.ctf/" in [i.payload for i in run("curl -s http://c.ctf/")]
    [pwn] = run("nc c.ctf 1337")
    assert "remote('c.ctf', 1337)" in pwn.payload
    assert any("checksec" in item.payload for item in run("./chall"))


def test_sudo_and_variables_are_looked_past():
    assert run("sudo strings a.bin")[0].title == "Search the strings for flags and secrets"
    assert run("LANG=C strings a.bin")[0].title == "Search the strings for flags and secrets"


def test_files_get_a_script_from_your_recipes(tmp_path, monkeypatch):
    folder = tmp_path / "builtin"
    (folder / "steg").mkdir(parents=True)
    (folder / "steg" / "meta.sh").write_text(
        "# athena: title = Metadata\n# athena: when = image\nexiftool {file} > /work/meta.txt\n"
    )
    monkeypatch.setattr(recipes, "BUILTIN_DIR", folder)
    (tmp_path / "pic.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 50)
    [script, analyse] = run("file pic.png", folder=str(tmp_path))
    assert script.title == "A script of things to try on pic.png"
    assert "exiftool pic.png > athena-work/meta.txt" in script.payload  # Relative to you.
    assert "mkdir -p athena-work" in script.payload
    assert analyse.payload == "athena ctf analyze pic.png"


def test_globs_and_mismatched_names_are_noticed(tmp_path):
    (tmp_path / "photo.jpg").write_bytes(b"PK\x03\x04" + b"\x00" * 40)
    (tmp_path / "README.txt").write_text("hi")
    items = run("file *", folder=str(tmp_path))
    assert items[0].title == "photo.jpg is really a ZIP archive, not a JPEG image"
    assert items[0].payload == "file photo.jpg && unzip -l photo.jpg"
    assert run("ls", folder=str(tmp_path))[0].title.startswith("photo.jpg is really")
    assert not any("README" in item.title for item in items)


def test_after_extracting_it_suggests_analysing_what_came_out(tmp_path):
    (tmp_path / "a.zip").write_bytes(b"PK\x03\x04")
    assert any(
        i.payload == "athena ctf analyze -r ." for i in run("unzip a.zip", folder=str(tmp_path))
    )


def test_a_failed_steghide_offers_words_from_the_challenge(tmp_path):
    (tmp_path / "pebble.jpg").write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 40)
    (tmp_path / "README.txt").write_text("They use the cat's name, Whiskers, for everything.")
    items = run("steghide extract -sf pebble.jpg", 1, folder=str(tmp_path))
    guesses = next(i for i in items if i.title.startswith("Try words from the challenge"))
    assert "pebble" in guesses.payload and "Whiskers" in guesses.payload


def suggest_for(text, folder, code=0):
    return run(text, code, folder)


def _runnable(items):
    return [item for item in items if item.runs]


def test_strings_can_be_run_on_a_real_file(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\x00flag{in_the_sandbox}\x00")
    [search, *_] = _runnable(suggest_for("strings a.bin", str(tmp_path)))
    assert search.run_file == str(tmp_path / "a.bin")


def test_commands_needing_more_than_the_sandbox_stay_copy_only(tmp_path):
    for text in ("nc host 1337", "curl http://example.test/", "nmap example.test", "not-a-tool"):
        code = 127 if text == "not-a-tool" else 0
        assert _runnable(suggest_for(text, str(tmp_path), code)) == []


def test_a_named_file_that_is_missing_or_a_link_is_not_runnable(tmp_path):
    assert _runnable(suggest_for("strings gone.bin", str(tmp_path))) == []
    (tmp_path / "real").write_text("x")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    assert all(
        i.run_file != str(tmp_path / "link") for i in suggest_for("strings link", str(tmp_path))
    )


@pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
def test_running_a_suggestion_finds_flags_in_the_sandbox(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\x00flag{in_the_sandbox}\x00")
    [search, *_] = _runnable(suggest_for("strings a.bin", str(tmp_path)))
    found = list(cli_assist.run_suggestion(search))
    assert any(f.kind == "flag" and f.title == "flag{in_the_sandbox}" for f in found)
    assert history.load("ctf")[0].recipe == "suggested-strings"


@pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
def test_a_file_name_cannot_add_commands_to_a_run(tmp_path):
    name = "a; touch pwned; b.bin"
    (tmp_path / name).write_bytes(b"\x00plain text here\x00")
    [search, *_] = _runnable(suggest_for(f"strings '{name}'", str(tmp_path)))
    assert "; touch" not in search.runs[0].script_for(tmp_path / name)


@pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
def test_a_run_has_no_network_or_home(tmp_path):
    file = tmp_path / "a.txt"
    file.write_text("x")
    script = (
        "# athena: title = Look around\n"
        "ls /home 2>&1; (exec 3<>/dev/tcp/1.1.1.1/53) 2>&1 && echo connected\n"
    )
    recipe = recipes.parse(script, Path("look.sh"), "ctf", builtin=False)
    item = Suggestion("assist", "Look", "copy", "x", runs=(recipe,), run_file=str(file))
    output = " ".join(f.detail for f in cli_assist.run_suggestion(item))
    assert "connected" not in output and "cannot access '/home'" in output


def test_a_run_refuses_a_file_that_has_gone(tmp_path):
    file = tmp_path / "a.txt"
    file.write_text("x")
    [search, *_] = _runnable(suggest_for("strings a.txt", str(tmp_path)))
    file.unlink()
    [only] = cli_assist.run_suggestion(search)
    assert only.kind == "warning"


def test_without_bubblewrap_nothing_runs(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("x")
    [search, *_] = _runnable(suggest_for("strings a.txt", str(tmp_path)))
    monkeypatch.setattr(sandbox, "problem", lambda: "bubblewrap isn't installed.")
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: pytest.fail("It ran."))
    [only] = cli_assist.run_suggestion(search)
    assert only.kind == "warning" and "bubblewrap" in only.detail


def test_a_script_that_runs_the_file_is_refused():
    with pytest.raises(recipes.RecipeError):
        cli_assist._script("bad", "Bad", "bash {file}")


def test_an_idea_is_not_repeated_in_the_same_terminal(tmp_path):
    (tmp_path / "a.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 64)
    session = cli_assist.Session()
    first = run("file a.png", folder=str(tmp_path), session=session)
    assert first
    again = run("file a.png", folder=str(tmp_path), session=session)
    assert not set(titles(first)) & set(titles(again))


def test_no_more_than_a_few_ideas_for_one_command(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\x00binary")
    items = run("strings a.bin", folder=str(tmp_path), session=cli_assist.Session())
    assert len(items) <= cli_assist.MAX_SUGGESTIONS


def test_tools_you_already_used_leave_the_script(tmp_path):
    (tmp_path / "a.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 64)
    session = cli_assist.Session()
    run("binwalk a.png", folder="/nowhere", session=session)
    [script] = [
        item
        for item in run("binwalk a.png", folder=str(tmp_path), session=session)
        if item.title.startswith("A script")
    ] or [None]
    assert script is None or "binwalk" not in script.payload


def test_only_looking_inside_is_not_extracting(tmp_path):
    (tmp_path / "a.zip").write_bytes(b"PK\x03\x04" + b"0" * 64)
    for text in ("binwalk a.zip", "unzip -l a.zip", "tar -tf a.zip", "7z l a.zip"):
        assert "Analyse what came out" not in titles(run(text, folder=str(tmp_path)))
    assert "Analyse what came out" in titles(run("binwalk -e a.zip", folder=str(tmp_path)))


def test_your_steps_are_no_longer_offered_as_a_recipe(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\x00binary")
    session = cli_assist.Session()
    for text in ("file a.bin", "xxd a.bin", "strings a.bin"):
        assert not [
            i for i in run(text, folder=str(tmp_path), session=session) if "recipe" in i.title
        ]
