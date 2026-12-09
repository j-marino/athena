from pathlib import Path

import pytest

from athena.core import filetypes, recipes
from athena.core.recipes import RecipeError, load_section, parse

RECIPE = """# athena: title = Look inside
# athena: about = Lists things.
# athena: when = image .bin
# athena: needs = strings
# athena: timeout = 12
# athena: clue = (?i)secret => A secret
strings {file}
"""


def write(folder: Path, name: str, text: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(text)
    return folder / name


def test_the_header_describes_the_recipe():
    recipe = parse(RECIPE, Path("look.sh"), "ctf")
    assert recipe.title == "Look inside"
    assert recipe.when == {"image", ".bin"}
    assert recipe.needs == ("strings",)
    assert recipe.timeout == 12
    assert recipe.clues[0][1] == "A secret"
    assert recipe.body == "strings {file}"


def test_the_file_is_quoted_for_display_and_given_a_safe_name_in_the_sandbox():
    recipe = parse(RECIPE, Path("look.sh"), "ctf")
    file = Path("/x/my $(evil).jpg")
    assert recipe.commands_for(file) == ("strings '/x/my $(evil).jpg'",)
    assert recipe.script_for(file) == "strings /challenge/my_evil_.jpg"


@pytest.mark.parametrize(
    "line",
    [
        "{file}",
        "./{file}",
        "'{file}' --help",
        "bash {file}",
        "python3 -u {file}",
        "/usr/bin/python3 {file}",
        "true; sh {file}",
        "echo $({file})",
        "env A=1 {file}",
        "chmod +x {file}",
        "timeout 5 {file}",
        "if true; then {file}; fi",
        "cp {file} /work/x && /work/x",
        "/lib64/ld-linux-x86-64.so.2 {file}",
        ". {file}",
    ],
)
def test_recipes_that_would_run_the_challenge_file_are_refused(line):
    with pytest.raises(RecipeError, match="never does"):
        parse(line, Path("bad.sh"), "ctf")


@pytest.mark.parametrize(
    "line",
    [
        "strings {file}",
        "checksec --file={file}",
        "head -c 10 {file} | xxd",
        "python3 -c 'import sys; print(sys.argv[1])' {file}",
        "steghide extract -sf {file} -p ''",
    ],
)
def test_recipes_that_only_read_the_file_are_allowed(line):
    parse(line, Path("ok.sh"), "ctf")


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("# athena: title = x\n", "no commands"),
        ("# athena: when = pictures\nls", "Unknown file kinds"),
        ("# athena: timeout = soon\nls", "number of seconds"),
        ("# athena: clue = ([ => x\nls", "invalid"),
        ("# athena: show = never\nls", "'show' must be"),
    ],
)
def test_bad_recipes_explain_why(text, problem):
    with pytest.raises(RecipeError, match=problem):
        parse(text, Path("bad.sh"), "ctf")


def test_yours_replace_athenas_and_can_be_turned_off(tmp_path):
    builtin, user = tmp_path / "builtin", tmp_path / "user"
    write(builtin / "ctf", "look.sh", RECIPE)
    write(builtin / "ctf", "other.sh", "# athena: title = Other\nls")
    write(user / "ctf", "look.sh", "# athena: title = My look\nfile {file}")
    write(user / "ctf", "other.disabled", "")
    write(user / "ctf", "broken.sh", "{file}")
    section = load_section("ctf", builtin, user)
    look, other = section.get("look"), section.get("other")
    assert look.title == "My look" and look.replaces_builtin and not look.builtin
    assert not other.enabled and other.builtin
    assert [recipe.name for recipe in section.enabled()] == ["look"]
    assert list(section.problems) == [str(user / "ctf" / "broken.sh")]


def test_a_new_folder_is_a_new_section(tmp_path):
    builtin, user = tmp_path / "builtin", tmp_path / "user"
    write(builtin / "ctf", "a.sh", "ls")
    write(user / "forensics", "a.sh", "ls")
    (user / "Not Valid").mkdir()
    assert recipes.section_names(builtin, user) == ["ctf", "forensics"]
    assert recipes.section_title("web-recon") == "Web Recon"


def test_file_kinds_come_from_content_and_extension():
    assert {"jpeg", "image", "media", "binary", ".jpg"} <= filetypes.kinds_of(
        "a.jpg", b"\xff\xd8\xff\xe0data\x00"
    )
    assert {"png", "image"} <= filetypes.kinds_of("x", b"\x89PNG\r\n\x1a\n")
    assert {"wav", "audio"} <= filetypes.kinds_of("x", b"RIFF\x00\x00\x00\x00WAVEfmt ")
    assert {"text"} <= filetypes.kinds_of("notes", b"hello there")
    assert "image" not in filetypes.kinds_of("a.jpg", b"plain text")


def test_a_section_can_name_itself_in_title_txt(tmp_path, monkeypatch):
    section = tmp_path / "usb"
    section.mkdir()
    (section / "title.txt").write_text("USB image\n")
    monkeypatch.setattr(recipes, "user_dir", lambda: tmp_path)
    assert recipes.section_title("usb") == "USB image"
    (section / "title.txt").write_text("[bold]" + "x" * 40 + "\n")
    # Too long to fit the sidebar, so the folder's own name is used instead.
    assert recipes.section_title("usb") == "Usb"
