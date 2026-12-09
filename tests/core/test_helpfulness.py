import os
import shutil
import subprocess
from pathlib import Path

import pytest
from PIL import Image
from typer.testing import CliRunner

import athena
from athena.cli import build_app
from athena.core import browser, learning, recipe_scan, recipes, sandbox
from athena.core.findings import Finding
from athena.core.registry import discover
from athena.domains.ctf import next_steps, progress, writeup
from athena.tools.ctf import brief, reversing
from athena.tools.ctf.scan import analyze_path


def _shipped_recipe(section, name):
    """Tests start with no recipes, so this reads the real one that ships with Athena."""
    file = Path(athena.__file__).parent / "parts" / "ctf" / "recipes" / section / f"{name}.sh"
    return recipes.parse(file.read_text(), file, section)


needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")


def test_the_description_gives_hints_and_the_flag_format(tmp_path):
    (tmp_path / "README.txt").write_text(
        "Our vault only opens for the right access code. Flag format: CTFX{...}"
    )
    described = brief.read(tmp_path)
    assert described.prefix == "CTFX" and described.prefix_source == "stated"
    found = brief.findings(described, "")
    titles = [f.title for f in found]
    assert "Using the flag format CTFX{...} from README.txt" in titles
    assert "The description hints at a check to reverse" in titles
    hint = next(f for f in found if "reverse" in f.title)
    assert 'From README.txt: "Our vault only opens for the right access code."' in hint.detail


def test_the_stated_prefix_is_used_to_find_flags(tmp_path):
    (tmp_path / "README.md").write_text("Flags look like ZZTOP{...}.")
    (tmp_path / "a.txt").write_text("here: ZZTOP{found_with_the_format}")
    assert "ZZTOP{found_with_the_format}" in {f.title for f in analyze_path(str(tmp_path))}


def test_no_hints_from_an_unrelated_readme(tmp_path):
    (tmp_path / "README.txt").write_text("Just a regular project.")
    assert brief.findings(brief.read(tmp_path), "") == []


def test_next_steps_shows_the_way_to_each_flag():
    findings = [
        Finding("a.jpg", "clue", "forensics", "It's really a ZIP archive, not a JPEG image"),
        Finding("a.jpg!notes.txt", "flag", "misc", "flag{x_y}", "Found as plain text. Check."),
        Finding("b.txt", "flag", "misc", "flag{z_z}", "Decoded in 2 layers: base64 -> hex\n..."),
        Finding("c", "clue", "rev", "Your input is compared byte by byte with a table in memory"),
        Finding("d", "tip", "misc", "Not important"),
    ]
    guide = next_steps.build(findings)
    assert guide.kind == "summary" and guide.title == "Next steps"
    assert (
        "a.jpg is really a ZIP archive -> notes.txt inside -> found as plain text" in guide.detail
    )
    assert "decoded base64 -> hex" in guide.detail
    assert "2. Your input is compared" in guide.detail and "Not important" not in guide.detail
    assert next_steps.build([Finding("x", "tip", "misc", "meh")]) is None


@needs_sandbox
def test_recipe_files_are_kept_safely(tmp_path):
    target = tmp_path / "file"
    target.write_text("x")
    out = tmp_path / "kept"
    script = (
        "mkdir -p /work/out/sub && echo hi > /work/out/sub/a.txt && "
        "printf '#!/bin/sh\\n' > /work/out/run.sh && chmod +x /work/out/run.sh && "
        "ln -s /etc/passwd /work/out/link"
    )
    result = sandbox.run(script, target, timeout=10, out_dir=out)
    names = sorted(Path(path).name for path in result.files)
    assert names == ["run.sh", "sub__a.txt"]  # The symlink isn't kept.
    assert all(not os.stat(path).st_mode & 0o111 for path in result.files)  # Nothing runnable.


@needs_sandbox
def test_a_recipe_writing_too_much_is_stopped(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "MAX_KEPT_BYTES", 1024 * 1024)
    target = tmp_path / "file"
    target.write_text("x")
    script = "i=0; while true; do head -c 1048576 /dev/zero > /work/out/f$i; i=$((i+1)); done"
    result = sandbox.run(script, target, timeout=20, out_dir=tmp_path / "kept")
    assert result.exit_code is None and not result.timed_out  # Stopped, not timed out.
    assert sum(os.path.getsize(f) for f in result.files) <= 1024 * 1024


def test_the_transform_search_reverses_common_checks():
    secret = b"flag{undo_the_loop}"
    key = [0x10, 0x22, 0x5A]
    table = bytes(((c ^ key[i % 3]) + 5 * i) & 0xFF for i, c in enumerate(secret))
    flag, how, script = reversing.solve(table, [0x10, 0x22, 0x5A, 0x99, 0x05])
    assert flag == "flag{undo_the_loop}"
    assert "repeating key [0x10, 0x22, 0x5a]" in how and "5 times its position" in how
    assert reversing.solve(bytes(range(20)), [1, 2]) is None


@needs_sandbox
@pytest.mark.skipif(
    shutil.which("gcc") is None or shutil.which("objdump") is None, reason="needs gcc and objdump"
)
def test_a_compiled_check_is_reversed(tmp_path):
    secret = b"flag{compiled_check}"
    table = ", ".join(str((c ^ 0x37) & 0xFF) for c in secret)
    (tmp_path / "c.c").write_text(
        "#include <stdio.h>\n#include <string.h>\n"
        f"static const unsigned char t[] = {{{table}}};\n"
        'int main(void){char b[64];if(!fgets(b,64,stdin))return 1;b[strcspn(b,"\\n")]=0;'
        f"if(strlen(b)!={len(secret)})return 1;"
        f"for(int i=0;i<{len(secret)};i++)if(((unsigned char)b[i]^0x37)!=t[i])return 1;"
        'puts("ok");return 0;}\n'
    )
    subprocess.run(["gcc", "-O1", "-o", tmp_path / "chal", tmp_path / "c.c"], check=True)
    (tmp_path / "c.c").unlink()
    found = list(analyze_path(str(tmp_path / "chal"), sandboxed=True))
    assert "flag{compiled_check}" in {f.title for f in found}


@needs_sandbox
def test_python_bytecode_is_read_without_running_it(tmp_path):
    source = tmp_path / "chal.py"
    source.write_text(
        "open('/tmp/athena-should-not-exist', 'w')\nSECRET = 'flag{in_the_bytecode}'\n"
    )
    subprocess.run(
        [
            "/usr/bin/python3",
            "-c",
            "import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2])",
            str(source),
            str(tmp_path / "chal.pyc"),
        ],
        check=True,
    )
    source.unlink()
    found = list(analyze_path(str(tmp_path / "chal.pyc"), sandboxed=True))
    assert "flag{in_the_bytecode}" in {f.title for f in found}
    assert not Path("/tmp/athena-should-not-exist").exists()


def test_lessons_fit_the_finding_and_explain_works():
    lesson = learning.lesson_for(Finding("a", "clue", "forensics", "It's really a ZIP archive"))
    assert lesson[0] == "magic-bytes" and "50 4B 03 04" in lesson[2]
    runner = CliRunner()
    app = build_app(discover())
    assert "Breaking weak RSA" in runner.invoke(app, ["explain", "rsa"]).output
    assert "magic-bytes" in runner.invoke(app, ["explain"]).output


def test_a_writeup_comes_from_saved_progress(tmp_path):
    saved = progress.Progress(
        "ctf",
        str(tmp_path),
        "",
        [
            Finding(
                "a.jpg",
                "clue",
                "forensics",
                "It's really a ZIP archive, not a JPEG image",
                "The name ends in .jpg.",
                ("file a.jpg",),
            ),
            Finding("a.jpg!n.txt", "flag", "misc", "flag{written_up}", "Found as plain text."),
        ],
        set(),
        "I tried unzip first.",
    )
    file = tmp_path / "p.md"
    progress.save(saved, file)
    text = writeup.from_file(file)
    assert "`flag{written_up}`" in text and "a.jpg is really a ZIP archive" in text
    assert "I tried unzip first." in text and "Magic bytes: what a file really is" in text
    assert "```sh\n   file a.jpg" in text


def test_only_images_athena_saved_are_opened(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr(browser, "_launch", lambda command: opened.append(command))
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "a.png").write_bytes(b"\x89PNG\r\n\x1a\nrest")
    (root / "evil.png").write_bytes(b"#!/bin/sh\necho hi\n")
    (tmp_path / "outside.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    browser.open_image(root / "a.png", root)
    for bad in (root / "evil.png", tmp_path / "outside.png"):
        with pytest.raises(browser.BrowserError):
            browser.open_image(bad, root)
    assert opened == [["xdg-open", str((root / "a.png").resolve())]]


@pytest.mark.skipif(
    not sandbox.available() or shutil.which("magick") is None, reason="needs magick and bubblewrap"
)
@pytest.mark.parametrize("section", ["ctf", "steg"])
def test_a_pattern_in_every_channel_is_noticed(tmp_path, section):
    """All three planes hold the same picture, so comparing them with each other can't find it."""
    target = tmp_path / "hidden.png"
    image = Image.effect_noise((400, 400), 90).convert("RGB")
    pixels = image.load()
    for y in range(400):
        for x in range(400):
            bit = (x // 8 + y // 8) % 2
            pixels[x, y] = tuple((value & ~1) | bit for value in pixels[x, y])
    image.save(target)
    recipe = _shipped_recipe(section, "bitplanes")
    found = list(recipe_scan.run_one(section, recipe, target))
    assert any(f.title == "One bit plane holds a picture or text, not noise" for f in found)


@pytest.mark.skipif(
    not sandbox.available() or shutil.which("magick") is None, reason="needs magick and bubblewrap"
)
def test_a_plain_noisy_photo_has_no_pattern(tmp_path):
    target = tmp_path / "noise.png"
    width, height = 300, 300
    Image.frombytes("RGB", (width, height), os.urandom(width * height * 3)).save(target)
    recipe = _shipped_recipe("steg", "bitplanes")
    found = list(recipe_scan.run_one("steg", recipe, target))
    assert not any("One bit plane" in f.title for f in found)
