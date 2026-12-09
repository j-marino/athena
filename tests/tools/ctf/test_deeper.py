import io
import random
import shutil
import subprocess
import zipfile

import pytest
from PIL import Image

from athena.core import sandbox
from athena.tools.ctf import rsa
from athena.tools.ctf.scan import analyze_path

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")


def findings(path, prefix="TRIAL", **options):
    return list(analyze_path(str(path), prefix, **options))


def titles(found):
    return {finding.title for finding in found}


def test_a_zip_named_like_an_image_is_called_out_and_read(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("notes.txt", "remember: TRIAL{inside_the_zip} " * 4)
    (tmp_path / "holiday.jpg").write_bytes(buffer.getvalue())
    found = findings(tmp_path)
    assert "It's really a ZIP archive, not a JPEG image" in titles(found)
    flag = next(f for f in found if f.title == "TRIAL{inside_the_zip}")
    assert flag.path == "holiday.jpg!notes.txt" and "Nothing was extracted" in flag.detail
    assert "Could be forensics" in titles(found)


def test_archives_inside_archives_are_read_but_bombs_are_not(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("deep.txt", "TRIAL{two_levels_down}")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("inner.zip", inner.getvalue())
        archive.writestr("bomb.txt", b"\x00" * (64 * 1024 * 1024))
    (tmp_path / "a.zip").write_bytes(outer.getvalue())
    found = findings(tmp_path)
    assert "TRIAL{two_levels_down}" in titles(found)
    assert not any("bomb.txt" in f.path for f in found)


def test_encoded_text_is_decoded_not_called_a_cipher(tmp_path):
    import base64

    (tmp_path / "m.txt").write_text(base64.b64encode(b"TRIAL{just_base64_twice}").decode())
    found = findings(tmp_path)
    assert "TRIAL{just_base64_twice}" in titles(found)
    assert "May be a simple cipher" not in titles(found)


def _prime(bits, rng):
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if all(pow(a, candidate - 1, candidate) == 1 for a in (2, 3, 5, 7, 11, 13)):
            return candidate


def _encrypt(message, n, e=65537):
    return pow(int.from_bytes(message, "big"), e, n)


def test_rsa_keys_sharing_a_prime_are_broken(tmp_path):
    rng = random.Random(1)
    p, q1, q2 = (_prime(256, rng) for _ in range(3))
    c = _encrypt(b"TRIAL{shared_prime}", p * q1)
    (tmp_path / "keys.txt").write_text(
        f"[alice]\nn = {p * q1}\ne = 65537\n\n[bob]\nn = {p * q2}\ne = 65537\n\n"
        f"[message to alice]\nc = {c}\n"
    )
    flag = next(f for f in findings(tmp_path) if f.kind == "flag")
    assert flag.title == "TRIAL{shared_prime}" and "share a prime factor" in flag.detail


def test_rsa_with_close_primes_or_a_small_e():
    rng = random.Random(2)
    p = _prime(256, rng)
    q = next(
        x for x in range(p + 2, p + 10_000, 2) if all(pow(a, x - 1, x) == 1 for a in (2, 3, 5))
    )
    c = _encrypt(b"flag{fermat_works}", p * q)
    [(kind, title, detail)] = rsa.analyse(f"n = {p * q}\ne = 65537\nc = {c}")
    assert (kind, title) == ("flag", "flag{fermat_works}") and "Fermat" in detail
    m = int.from_bytes(b"flag{tiny_e}", "big")
    big = _prime(512, rng) * _prime(512, rng)
    assert rsa.analyse(f"n = {big}\ne = 3\nc = {m**3}")[0][1] == "flag{tiny_e}"


def test_rsa_that_holds_says_what_was_tried():
    rng = random.Random(3)
    [(kind, title, detail)] = rsa.analyse(f"n = {_prime(256, rng) * _prime(256, rng)}\ne = 65537")
    assert kind == "tip" and "factordb" in detail


@needs_sandbox
@pytest.mark.skipif(
    shutil.which("steghide") is None or shutil.which("exiftool") is None,
    reason="needs steghide and exiftool",
)
def test_the_passphrase_in_the_metadata_is_found(tmp_path, monkeypatch):
    from athena.core import recipes

    builtin = recipes.Path(recipes.__file__).resolve().parent.parent / "parts" / "ctf" / "recipes"
    monkeypatch.setattr(recipes, "BUILTIN_DIR", builtin)
    rng = random.Random(4)
    image = Image.new("RGB", (400, 400))
    image.putdata([tuple(rng.randrange(256) for _ in range(3)) for _ in range(400 * 400)])
    image.save(tmp_path / "cat.jpg", quality=95)
    (tmp_path / "secret.txt").write_text("TRIAL{named_after_the_cat}")
    subprocess.run(
        [
            "steghide",
            "embed",
            "-q",
            "-cf",
            tmp_path / "cat.jpg",
            "-ef",
            tmp_path / "secret.txt",
            "-p",
            "Biscuit",
            "-f",
        ],
        check=True,
    )
    (tmp_path / "secret.txt").unlink()
    # Like a challenge author: the description goes in after hiding the data.
    subprocess.run(
        [
            "exiftool",
            "-q",
            "-overwrite_original",
            "-ImageDescription=Biscuit asleep on the sofa",
            tmp_path / "cat.jpg",
        ],
        check=True,
    )
    from athena.core.recipe_scan import collect

    found = collect("ctf", str(tmp_path / "cat.jpg"), "TRIAL", analyze_path)
    assert "TRIAL{named_after_the_cat}" in titles(found)
    assert "The passphrase was a word from the challenge" in titles(found)


@needs_sandbox
@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_secrets_deleted_from_git_are_found(tmp_path):
    import base64

    site = tmp_path / "www"
    site.mkdir()

    def git(*args):
        subprocess.run(
            ["git", "-C", site, *args],
            check=True,
            capture_output=True,
            env={
                "GIT_AUTHOR_NAME": "a",
                "GIT_AUTHOR_EMAIL": "a@a",
                "PATH": "/usr/bin",
                "GIT_COMMITTER_NAME": "a",
                "GIT_COMMITTER_EMAIL": "a@a",
                "HOME": str(tmp_path),
            },
        )

    git("init", "-q")
    token = base64.b64encode(b"TRIAL{git_remembers}").decode()
    (site / "config.js").write_text(f'const token = "{token}";\n')
    git("add", ".")
    git("commit", "-qm", "add config")
    (site / "config.js").unlink()
    git("commit", "-qam", "remove secrets")
    assert "TRIAL{git_remembers}" not in titles(findings(site))  # Only with the sandbox on.
    found = findings(site, sandboxed=True)
    assert "TRIAL{git_remembers}" in titles(found)
    assert "Its history has 2 commits" in titles(found)
    assert any(t.startswith("A commit removed this") for t in titles(found))


@needs_sandbox
@pytest.mark.skipif(
    shutil.which("gcc") is None or shutil.which("objdump") is None, reason="needs gcc and objdump"
)
def test_the_check_logic_recipe_finds_the_length_check(tmp_path, monkeypatch):
    from athena.core import recipe_scan, recipes

    builtin = recipes.Path(recipes.__file__).resolve().parent.parent / "parts" / "ctf" / "recipes"
    monkeypatch.setattr(recipes, "BUILTIN_DIR", builtin)
    source = tmp_path / "check.c"
    source.write_text(
        "#include <stdio.h>\n#include <string.h>\nint main(){char b[64];fgets(b,64,stdin);"
        'b[strcspn(b,"\\n")]=0;if(strlen(b)!=12)return 1;'
        'for(int i=0;i<12;i++)if((b[i]^0x42)!="abcdefghijkl"[i])return 1;puts("ok");}\n'
    )
    subprocess.run(["gcc", "-O1", "-o", tmp_path / "check", source], check=True)
    recipe = recipes.load_section("ctf").get("check-logic")
    output = "\n".join(f.detail for f in recipe_scan.run_one("ctf", recipe, tmp_path / "check"))
    assert "the input must be 12 characters long" in output


def test_a_folder_with_only_a_readme_and_one_subfolder_is_scanned_inside(tmp_path):
    (tmp_path / "README.txt").write_text("a challenge")
    (tmp_path / "www").mkdir()
    (tmp_path / "www" / "index.html").write_text("<html>TRIAL{inside_www}</html>")
    found = findings(tmp_path)
    assert "Scanned inside www/" in titles(found) and "TRIAL{inside_www}" in titles(found)
    (tmp_path / "other").mkdir()  # Two subfolders: no guessing, so a tip names them.
    tip = next(f for f in findings(tmp_path) if "subfolders weren't" in f.title)
    assert "other/" in tip.detail and "www/" in tip.detail
