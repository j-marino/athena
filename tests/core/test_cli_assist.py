from athena.core import cli_assist, recipes
from athena.core.terminal import Command


def run(text, code=0, folder="/tmp", session=None):
    return cli_assist.suggest(Command("1", code, folder, text), session)


def titles(items):
    return [item.title for item in items]


def test_a_missing_tool_gets_an_install_command():
    [install, *_] = run("binwalk x.bin", 127)
    assert install.payload == "sudo dnf install binwalk"
    assert run("nosuchtool-x", 127)[0].payload.startswith("dnf provides")


def test_a_failed_steghide_suggests_stegseek():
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


def test_your_steps_on_a_file_can_become_a_recipe(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\x00binary")
    session = cli_assist.Session()
    run("file a.bin", folder=str(tmp_path), session=session)
    run("xxd a.bin | head", folder=str(tmp_path), session=session)
    items = run("strings -n 8 a.bin", folder=str(tmp_path), session=session)
    [save] = [item for item in items if item.action == cli_assist.SAVE_RECIPE]
    assert save.payload.splitlines()[2:] == [
        "file {file}",
        "xxd {file} | head",
        "strings -n 8 {file}",
    ]
    recipes.parse(save.payload, tmp_path / "mine.sh", "ctf", builtin=False)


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


def test_viewing_commands_and_athena_are_left_out_of_recipes(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\x00binary")
    session = cli_assist.Session()
    run("cat a.bin", folder=str(tmp_path), session=session)
    run("athena ctf analyze a.bin", folder=str(tmp_path), session=session)
    run("xxd a.bin", folder=str(tmp_path), session=session)
    items = run("strings a.bin", folder=str(tmp_path), session=session)
    [save] = [item for item in items if item.action == cli_assist.SAVE_RECIPE]
    assert save.payload.splitlines()[2:] == ["xxd {file}", "strings {file}"]
