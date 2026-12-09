"""Reading a found stick's image: the usb recipes and Athena's own checks (plan 4.4).

The test images are made here, without root, by mtools. Where a tool is missing the test skips
and says which, and the recipes are only shown, never run.
"""

import io
import json
import os
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import isolated, recipes, sandbox
from athena.core.registry import discover
from athena.domains.recon import image
from athena.tools.recon import image_run

runner = CliRunner()
RLO = "‮"
MTOOLS = shutil.which("mformat") and shutil.which("mcopy") and shutil.which("mdel")
needs_mtools = pytest.mark.skipif(
    not MTOOLS, reason="mtools isn't installed (sudo dnf install mtools), so no FAT image to read"
)
needs_sleuthkit = pytest.mark.skipif(
    not all(shutil.which(p) for p in ("mmls", "fsstat", "fls", "icat")),
    reason="Sleuth Kit isn't installed (sudo dnf install sleuthkit), so its recipes can't run",
)
needs_sandbox = pytest.mark.skipif(
    not sandbox.available(), reason="bubblewrap can't make a sandbox here, so nothing is run"
)
ENV = {**os.environ, "MTOOLS_SKIP_CHECK": "1", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


@pytest.fixture(autouse=True)
def usb_recipes(monkeypatch):
    """The shared conftest hides every part's recipes. These tests need the recon part's."""
    from athena.core import parts

    folder = parts.installed().get("recon").root / "recipes"
    monkeypatch.setattr(recipes, "part_recipe_dirs", lambda: [folder])


def _m(*arguments: str) -> None:
    subprocess.run(arguments, check=True, env=ENV, capture_output=True, timeout=30)


def _docx(author: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(
            "docProps/core.xml",
            f"<cp:coreProperties><dc:creator>{author}</dc:creator></cp:coreProperties>",
        )
    return buffer.getvalue()


def _zip(*names: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, "x")
    return buffer.getvalue()


def make_fat(folder: Path, name: str = "fat.img", size_mb: int = 4) -> Path:
    """A FAT stick with every trick the checks look for, made without root."""
    path = folder / name
    with open(path, "wb") as handle:
        handle.truncate(size_mb * 1024 * 1024)
    _m("mformat", "-i", str(path), "-v", "DANSSTICK", "::")
    files = folder / "files"
    files.mkdir(exist_ok=True)
    contents = {
        "autorun.inf": b"[autorun]\nopen=setup.exe\n",
        "photo.jpg.exe": b"MZ\x90\x00" + bytes(60),
        f"invoice{RLO}gpj.exe": b"MZ\x90\x00",
        "holiday.jpg": b"MZ\x90\x00 a program dressed as a photo",
        "Resume.docx": _docx("Dana Example"),
        "parcel.zip": _zip("label.pdf.exe", "readme.txt"),
        "secret.txt": b"the hidden one\n",
        "gone.txt": b"deleted, but still here\n",
        "notes.txt": b"meeting at noon\n",
    }
    for file_name, data in contents.items():
        (files / file_name).write_bytes(data)
        _m("mcopy", "-i", str(path), str(files / file_name), f"::{file_name}")
    _m("mmd", "-i", str(path), "::Users")
    _m("mmd", "-i", str(path), "::Users/dana")
    _m("mcopy", "-i", str(path), str(files / "notes.txt"), "::Users/dana/notes.txt")
    _m("mattrib", "-i", str(path), "+h", "::secret.txt")
    _m("mdel", "-i", str(path), "::gone.txt")
    return path


def make_partitioned(folder: Path) -> Path:
    """An MBR stick: one FAT partition at sector 2048, and data hidden after it ends."""
    fat = make_fat(folder, "part.img", 2).read_bytes()
    sectors = len(fat) // 512
    mbr = bytearray(512)
    mbr[446:462] = bytes([0x80, 0, 0, 0, 0x0C, 0, 0, 0]) + struct.pack("<II", 2048, sectors)
    mbr[510:512] = b"\x55\xaa"
    path = folder / "stick.img"
    with open(path, "wb") as handle:
        handle.write(mbr)
        handle.write(bytes(2048 * 512 - 512))
        handle.write(fat)
        handle.write(b"HIDDEN PAYLOAD " * 100 + bytes(4096))
    return path


def rules(findings) -> set[str]:
    return {finding.rule for finding in findings}


@needs_mtools
def test_athenas_own_reader_finds_every_trick_on_a_fat_stick(tmp_path):
    found = list(image.scan(str(make_fat(tmp_path))))
    by_rule = {finding.rule: finding for finding in found}
    assert {
        "recon.image.read",
        "recon.image.autorun",
        "recon.image.disguised",
        "recon.image.executables",
        "recon.image.hidden_or_deleted",
        "recon.image.owner_clues",
    } <= set(by_rule)
    disguised = by_rule["recon.image.disguised"].detail
    assert "photo.jpg.exe" in disguised and "invoice<U+202E>gpj.exe" in disguised
    assert RLO not in disguised
    assert "holiday.jpg: Its name ends in .jpg, but its first bytes say" in disguised
    assert "parcel.zip, inside it label.pdf.exe" in disguised
    hidden = by_rule["recon.image.hidden_or_deleted"].detail
    assert "secret.txt" in hidden and "_one.txt" in hidden
    owners = by_rule["recon.image.owner_clues"].detail
    assert "DANSSTICK" in owners and "dana (Users/dana)" in owners
    assert "An author written in Resume.docx: Dana Example" in owners
    for finding in found:
        assert [line.split(":")[0] for line in finding.detail.splitlines() if line[:1] != " "][
            :1
        ] == ["Saw"]
        assert "Means:" in finding.detail and "Do:" in finding.detail


@needs_mtools
def test_data_after_the_last_partition_is_found(tmp_path):
    found = list(image.scan(str(make_partitioned(tmp_path))))
    by_rule = {finding.rule: finding for finding in found}
    assert by_rule["recon.image.partitions"].title == "1 partition (MBR)"
    assert "offset:2048" in {f.path for f in found if f.rule == "recon.image.read"}
    spare = by_rule["recon.image.spare_space"]
    assert spare.path == f"spare_space:{(2048 + 2 * 2048) * 512}"
    assert "1,500 bytes that aren't zero" in spare.detail
    assert "recon.image.autorun" in by_rule


def test_a_crafted_image_fails_safely(tmp_path):
    loop = bytearray(4 * 1024 * 1024)
    # A FAT12 boot sector whose root folder points at itself, with a looping FAT.
    loop[0:3] = b"\xeb\x3c\x90"
    struct.pack_into("<HBHBHH", loop, 11, 512, 1, 1, 2, 16, 8192)
    struct.pack_into("<H", loop, 22, 12)
    loop[0x36:0x3B] = b"FAT12"
    loop[510:512] = b"\x55\xaa"
    root = 512 * (1 + 2 * 12)
    loop[root : root + 11] = b"LOOP       "
    loop[root + 11] = 0x10
    struct.pack_into("<H", loop, root + 26, 2)
    loop[512 + 3 : 512 + 5] = b"\x02\x00"  # Cluster 2 points to itself.
    path = tmp_path / "loop.img"
    path.write_bytes(bytes(loop))
    found = list(image.scan(str(path)))
    assert any(finding.rule == "recon.image.read" for finding in found)
    (tmp_path / "junk.img").write_bytes(os.urandom(64 * 1024))
    assert list(image.scan(str(tmp_path / "junk.img")))
    (tmp_path / "empty.img").write_bytes(b"")
    assert all(f.rule == image.META_UNREAD for f in image.scan(str(tmp_path / "empty.img")))


def test_offsets_from_mmls_are_only_plain_numbers_in_range():
    text = """DOS Partition Table
      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  000:000   0000002048   0000204799   0000202752   Win95 FAT32 (0x0c)
003:  000:001   0000204800;reboot   0000204900   0000000100   Linux (0x83)
004:  000:002   99999999999999   99999999999999   0000000001   Huge
"""
    assert image.offsets_from_mmls(text) == [2048]
    assert image.offsets_from_mmls("Cannot determine partition type") == [0]
    assert image.offsets_file([2048, 0]) == b"2048\n0\n"


def test_fls_output_is_read_by_partition_and_deleted_files_are_marked():
    text = "== offset 2048 ==\nr/r 4:\tautorun.inf\nr/r * 13:\t_one.txt\nd/d 11:\tUsers\n"
    text += "v/v 130675:\t$MBR\nr/r 3:\tLABEL  (Volume Label Entry)\n"
    listed = image.entries_from_fls(text)
    assert [entry.path for entry in listed[2048]] == ["autorun.inf", "_one.txt", "Users"]
    assert [entry.deleted for entry in listed[2048]] == [False, True, False]
    hits = image.judge([image.Volume(2048, entries=listed[2048])])
    assert {hit.rule for hit in hits} == {"recon.image.autorun", "recon.image.hidden_or_deleted"}


def test_every_usb_recipe_loads_and_none_runs_the_image():
    section = recipes.load_section("usb")
    assert section.problems == {}
    assert {recipe.name for recipe in section.recipes} == {
        "partitions",
        "filesystem",
        "files",
        "fat",
        "archive-list",
        "extract",
    }
    for recipe in section.recipes:
        script = recipe.script_for(Path("found.img"))
        assert "/challenge/found.img" in script
        assert recipe.category == "forensics"
    assert section.get("extract").keeps_files


def test_without_a_sandbox_the_recipes_are_only_shown(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "available", lambda: False)
    ran = []
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: ran.append(a))
    path = tmp_path / "found.img"
    path.write_bytes(bytes(4096))
    result = image_run.read(path)
    assert ran == []
    recipe_checks = [c for c in result.checks if c.id.startswith("recon.image.recipe.")]
    assert recipe_checks and all(check.status == "skipped" for check in recipe_checks)
    assert all(source["exit_code"] is None and source["commands"] for source in result.sources)


def test_a_missing_tool_is_said_with_how_to_install_it(tmp_path, monkeypatch):
    real = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name: None if name == "mmls" else real(name))
    path = tmp_path / "found.img"
    path.write_bytes(bytes(4096))
    result = image_run.read(path)
    partitions = next(c for c in result.checks if c.id == "recon.image.recipe.partitions")
    assert partitions.status == "skipped"
    assert "needs mmls, which isn't installed" in partitions.reason
    assert "sudo dnf install sleuthkit" in partitions.reason


@needs_mtools
@needs_sleuthkit
@needs_sandbox
def test_the_cli_reads_an_image_in_the_sandbox(tmp_path):
    path = make_partitioned(tmp_path)
    result = runner.invoke(build_app(discover()), ["recon", "usb", "image", str(path), "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    found = {finding["rule"] for finding in data["findings"]}
    assert {
        "recon.image.autorun",
        "recon.image.disguised",
        "recon.image.spare_space",
        "recon.image.extract",
    } <= found
    statuses = {check["id"]: check["status"] for check in data["checks"]}
    assert statuses["recon.image.checks"] == "ran"
    assert statuses["recon.image.recipe.partitions"] == "ran"
    # The partition table's start sector reached the other recipes as a parsed number.
    sources = {source["id"]: source for source in data["sources"]}
    assert "== offset 2048 ==" in sources["recipe.files"]["output"]
    assert "photo.jpg.exe" in sources["recipe.files"]["output"]
    spare = next(f for f in data["findings"] if f["rule"] == "recon.image.spare_space")
    assert spare["actions"][0]["argv"][0].startswith(f"tail -c +{(2048 + 4096) * 512 + 1} ")
    assert all(
        f["contains_external_text"] for f in data["findings"] if f["rule"] != "recon.image.extract"
    )


@needs_mtools
@needs_sleuthkit
@needs_sandbox
def test_extracted_files_are_plain_data_and_go_to_the_ctf_tools(tmp_path):
    from athena.core import parts

    path = make_fat(tmp_path)
    result = image_run.read(path, extract=True)
    assert result.files
    for name in result.files:
        assert os.stat(name).st_mode & 0o777 == 0o644
        assert Path(name).parent.name == "fat.img-extract"
    names = {Path(name).name for name in result.files}
    assert any(name.endswith("-deleted-_one.txt") for name in names)
    extracted = next(f for f in result.findings if f.rule == "recon.image.extracted")
    if parts.installed().get("ctf"):
        assert extracted.actions[0].argv[:3] == ("athena", "ctf", "analyze")
    else:
        assert "athena install ctf" in extracted.detail


def test_without_the_ctf_part_extracted_files_say_how_to_add_it(monkeypatch):
    from athena.core import parts

    monkeypatch.setattr(parts, "installed", lambda: parts.PartDiscovery())
    finding = image_run._extracted(("/tmp/out/p0-4-file-a.txt",))
    assert "To add it: athena install ctf" in finding.detail and not finding.actions


@needs_mtools
@needs_sandbox
def test_the_checks_run_in_the_sandboxed_worker(tmp_path):
    import threading

    found = list(isolated.stream(image.scan, str(make_fat(tmp_path)), stop=threading.Event()))
    assert "recon.image.disguised" in rules(found)
    assert isolated.NO_SANDBOX_TITLE not in {finding.title for finding in found}


@needs_mtools
def test_owner_clues_are_shown_and_never_stored(tmp_path):
    path = make_fat(tmp_path)
    result = runner.invoke(build_app(discover()), ["recon", "usb", "image", str(path)])
    assert result.exit_code == 0, result.output
    assert "Dana Example" in result.stdout
    home = Path(os.environ["HOME"])
    stored = [
        file
        for folder in (home, *(Path(os.environ[k]) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")))
        if folder.exists()
        for file in folder.rglob("*")
        if file.is_file() and b"Dana Example" in file.read_bytes()
    ]
    assert stored == []


def test_a_missing_image_is_a_usage_error(tmp_path):
    result = runner.invoke(
        build_app(discover()), ["recon", "usb", "image", str(tmp_path / "nothing.img")]
    )
    assert result.exit_code == 2
