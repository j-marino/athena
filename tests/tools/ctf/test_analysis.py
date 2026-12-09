import base64
import io
import os
import struct
import subprocess
import threading
import zipfile

import pytest
from PIL import Image

from athena.domains.ctf.flags import find_flags
from athena.tools.ctf import analyzers
from athena.tools.ctf.findings import Finding, summarise
from athena.tools.ctf.identify import identify
from athena.tools.ctf.scan import MAX_FILES, ScanError, analyze_path


def run(path, prefix=""):
    return list(analyze_path(str(path), prefix))


def titles(findings):
    return [finding.title for finding in findings]


def by_kind(findings, kind):
    return [finding for finding in findings if finding.kind == kind]


def elf(
    *, pie=False, exec_stack=False, relro=False, interp=True, symtab=True, extra=b"", bits64=True
):
    """Build just enough of a 64-bit ELF for the parser. It can't actually run."""
    headers = [(0x6474E551, 7 if exec_stack else 6)]
    if relro:
        headers.append((0x6474E552, 4))
    if interp:
        headers.append((3, 4))
    phoff = 64
    table = b"".join(struct.pack("<IIQQQQQQ", t, f, 0, 0, 0, 0, 0, 0) for t, f in headers)
    shoff = phoff + len(table)
    sections = struct.pack("<IIQQQQIIQQ", 0, 2 if symtab else 1, 0, 0, 0, 0, 0, 0, 0, 0)
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack(
        "<HHIQQQIHHHHHH", 3 if pie else 2, 62, 1, 0, phoff, shoff, 0, 64, 56, len(headers), 64, 1, 0
    )
    return header + table + sections + extra


@pytest.fixture
def sample(tmp_path):
    def write(name, content):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    return write


# ---- flags


@pytest.mark.parametrize(
    ("data", "how"),
    [
        (b"xx flag{plain_one} yy", "plain text"),
        (b"HTB{uppercase_prefix}", "plain text"),
        (base64.b64encode(b"flag{in_base64}"), "base64"),
        (b"flag{hex_one}".hex().encode(), "hex"),
        (b"}desrever{galf", "reversed"),
        (b"synt{ebg13}", "ROT13"),
        (bytes(c ^ 0x42 for c in b"x flag{xored} y"), "XOR with key 0x42"),
        ("flag{utf16le}".encode("utf-16-le"), "wide (UTF-16) text"),
    ],
)
def test_flags_are_found_through_common_encodings(data, how):
    assert any(hit.how == how for hit in find_flags(data))


def test_custom_prefix_is_found_and_treated_literally():
    assert find_flags(b"myctf.x{custom_value}", "myctf.x")[0].value == "myctf.x{custom_value}"
    assert not any("custom" in hit.value for hit in find_flags(b"myctfax{custom_value}", "myctf.x"))


@pytest.mark.parametrize(
    "data", [b"int main() { return 0; }", b"flag{}", b"flag{%s}", b"plain words", b""]
)
def test_ordinary_text_has_no_flags(data):
    assert find_flags(data, source_code=True) == []


def test_loose_pattern_is_skipped_for_source_code():
    assert find_flags(b"SOMETHING{value_here}")
    assert find_flags(b"SOMETHING{value_here}", source_code=True) == []


# ---- file types


@pytest.mark.parametrize(
    ("name", "data", "expected"),
    [
        ("a.jpg", b"\x7fELF\x02\x01", "elf"),
        ("a.txt", b"\x89PNG\r\n\x1a\n", "png"),
        ("a", b"PK\x03\x04", "zip"),
        ("a", b"RIFF\x00\x00\x00\x00WAVEfmt", "wav"),
        ("a.vmem", b"\x00\x01\x02", "memory"),
        ("a.img", b"\x00\x01\x02", "disk"),
        ("a", b"plain text", "text"),
        ("a", b"\x00\x01\x02\xff", "binary"),
    ],
)
def test_file_type_comes_from_content_first(name, data, expected):
    assert identify(name, data) == expected


# ---- ELF


def test_weak_binary_with_gets_suggests_overwriting_the_return_address(sample):
    path = sample("vuln", elf(extra=b"\0gets\0system\0win\0/bin/sh\0"))
    found = run(path)
    risky = next(f for f in found if f.title.startswith("Risky input"))
    assert "ret2win" in risky.detail
    assert "Interesting names: win" in titles(found)
    assert "system or /bin/sh is present" in titles(found)


def test_protections_are_read_correctly(sample):
    weak = run(sample("weak", elf(exec_stack=True)))[0].detail
    assert "PIE off" in weak and "NX off" in weak and "no canary" in weak and "no RELRO" in weak
    strong = run(sample("strong", elf(pie=True, relro=True, extra=b"\0__stack_chk_fail\0")))[
        0
    ].detail
    assert (
        "PIE on" in strong
        and "NX on" in strong
        and "canary found" in strong
        and "has RELRO" in strong
    )


def test_function_names_must_be_whole_words(sample):
    found = run(sample("a", elf(extra=b"\0forgets\0systemd\0winter\0")))
    assert not any(f.title.startswith(("Risky", "Interesting", "system")) for f in found)


@pytest.mark.parametrize(
    "data", [b"\x7fELF", b"\x7fELF" + b"\xff" * 60, elf()[:70], elf()[:64] + b"\xff" * 10]
)
def test_damaged_binaries_never_crash(sample, data):
    run(sample("broken", data))


def test_huge_header_counts_are_bounded(sample):
    data = bytearray(elf())
    struct.pack_into("<H", data, 56, 65535)
    struct.pack_into("<H", data, 60, 65535)
    run(sample("huge", bytes(data)))


# ---- media and containers


def png(**kwargs):
    buffer = io.BytesIO()
    Image.new("RGB", (4, 4), "red").save(buffer, "PNG", **kwargs)
    return buffer.getvalue()


def test_clean_png_has_no_false_alarms(sample):
    assert by_kind(run(sample("a.png", png())), "clue") == []


def test_data_after_png_end_is_found(sample):
    assert "5 bytes after the end of the image" in titles(run(sample("a.png", png() + b"hello")))


def test_changed_png_dimensions_are_found(sample):
    data = bytearray(png())
    data[16:20] = struct.pack(">I", 9)
    found = run(sample("a.png", bytes(data)))
    assert any("IHDR" in title for title in titles(found))
    assert any("width or height" in f.detail for f in found)


def test_truncated_png_never_crashes(sample):
    run(sample("a.png", png()[:30]))


def test_jpeg_trailing_data(sample):
    buffer = io.BytesIO()
    Image.new("RGB", (4, 4)).save(buffer, "JPEG")
    assert any("after the end" in t for t in titles(run(sample("a.jpg", buffer.getvalue() + b"x"))))


def make_zip(names, comment=b""):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, "content")
        archive.comment = comment
    return buffer.getvalue()


def test_zip_is_listed_without_being_extracted(sample, tmp_path):
    found = run(sample("a.zip", make_zip(["inner.txt"], b"a hint")))
    assert "Archive with 1 files" in titles(found)
    assert "inner.txt" in next(f.detail for f in found if f.title.startswith("Archive"))
    assert "ZIP comment" in titles(found)
    assert not (tmp_path / "inner.txt").exists()


def test_zip_contents_identify_apps_and_java(sample):
    assert "This is an Android app" in titles(
        run(sample("a.apk", make_zip(["AndroidManifest.xml"])))
    )
    assert "This is a Java archive" in titles(run(sample("a.jar", make_zip(["A.class"]))))


def test_password_protected_zip_is_recognised(sample):
    data = bytearray(make_zip(["a"]))
    data[6] |= 1
    central = data.find(b"PK\x01\x02")
    data[central + 8] |= 1
    assert "Password-protected ZIP" in titles(run(sample("a.zip", bytes(data))))


def test_damaged_zip_never_crashes(sample):
    assert "Damaged ZIP" in titles(run(sample("a.zip", b"PK\x03\x04garbage")))


def test_zip_bomb_is_never_decompressed(sample):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.bin", b"\0" * (64 * 1024 * 1024))
    assert len(buffer.getvalue()) < 1024 * 1024
    assert "Archive with 1 files" in titles(run(sample("bomb.zip", buffer.getvalue())))


def test_pcap_clues(sample):
    payload = b"GET / HTTP/1.1\r\nAuthorization: Basic abc\r\n"
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    data += struct.pack("<IIII", 0, 0, len(payload), len(payload)) + payload
    found = titles(run(sample("a.pcap", data)))
    assert "Network capture with about 1 packets" in found
    assert "HTTP Basic credentials in the capture" in found


def test_random_data_looks_encrypted(sample):
    assert any("Looks encrypted" in t for t in titles(run(sample("a.bin", os.urandom(8192)))))


def test_embedded_file_is_reported_with_its_offset(sample):
    data = b"\x00\x01" * 50 + b"%PDF-1.7 hidden"
    assert "PDF hidden at offset 100" in titles(run(sample("a.bin", data)))


# ---- text and source


@pytest.mark.parametrize(
    ("name", "source", "expected"),
    [
        ("a.py", "pickle.loads(x)", "Unsafe pickle"),
        ("a.py", "render_template_string(x)", "Possible template injection"),
        ("a.py", "AES.new(k, AES.MODE_ECB)", "AES in ECB mode"),
        ("a.c", "gets(buf);", "gets() in the source"),
        ("a.c", "printf(input);", "Possible format string bug"),
        ("a.php", "unserialize($_GET['a']);", "PHP unserialize"),
        ("a.php", "include($_GET['p']);", "File inclusion from user input"),
        ("a.js", "eval(x)", "eval in JavaScript"),
    ],
)
def test_source_patterns(sample, name, source, expected):
    found = run(sample(name, source))
    assert expected in titles(found)
    assert any("Line 1" in f.detail for f in found if f.title == expected)


def test_safe_format_string_is_not_flagged(sample):
    assert "Possible format string bug" not in titles(run(sample("a.c", 'printf("%s", input);')))


def test_patterns_only_apply_to_their_language(sample):
    assert "gets() in the source" not in titles(run(sample("a.py", "gets(buf)")))


def test_rsa_values_are_recognised(sample):
    assert "Looks like RSA values" in titles(run(sample("out.txt", "n = 3233\ne = 3\nc = 2790\n")))


def test_private_key_and_remote_service(sample):
    assert "Contains a private key" in titles(
        run(sample("k.pem", "-----BEGIN RSA PRIVATE KEY-----\nabc\n"))
    )
    assert "Remote service mentioned" in titles(run(sample("n.txt", "nc chal.test 1337")))


def test_substitution_cipher_is_suggested(sample):
    text = (
        "Wkh fkdoohqjh frqwdlqv d vhfuhw phvvdjh wkdw zdv "
        "kloghq xvlqj d yhub rog flskhu iurp wkh ghvhuw"
    )
    assert "May be a simple cipher" in titles(run(sample("c.txt", text)))


def test_plain_english_is_not_called_a_cipher(sample):
    text = (
        "The quick brown fox jumps over the lazy dog and then it ran into the woods for some food"
    )
    found = titles(run(sample("note.txt", text)))
    assert "May be a simple cipher" not in found
    assert "May be a polyalphabetic cipher" not in found


# ---- safety


def test_nothing_is_ever_run(sample, tmp_path):
    marker = tmp_path / "RAN"
    script = sample("run.sh", f"#!/bin/sh\ntouch {marker}\n")
    python = sample("run.py", f"import pathlib; pathlib.Path({str(marker)!r}).touch()\n")
    os.chmod(script, 0o755)
    os.chmod(python, 0o755)
    run(tmp_path)
    assert not marker.exists()


def test_analysis_never_starts_a_process(sample, monkeypatch, tmp_path):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("a process was started")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    sample("a.zip", make_zip(["x"]))
    sample("b", elf())
    sample("c.png", png())
    run(tmp_path)


def test_folder_is_unchanged_by_analysis(sample, tmp_path):
    sample("a.zip", make_zip(["x"]))
    sample("b.txt", "flag{x_y}")
    before = sorted(path.name for path in tmp_path.rglob("*"))
    run(tmp_path)
    assert sorted(path.name for path in tmp_path.rglob("*")) == before


def test_symlinks_are_reported_but_never_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("flag{outside_secret}")
    root = tmp_path / "root"
    root.mkdir()
    (root / "file_link").symlink_to(outside / "secret.txt")
    (root / "dir_link").symlink_to(outside, target_is_directory=True)
    found = run(root)
    assert not by_kind(found, "flag")
    assert any(title.startswith("Symbolic link") for title in titles(found))


def test_malicious_filename_cannot_inject_terminal_codes_or_commands(tmp_path):
    (tmp_path / "x\x1b[2J'; touch pwned; '.png").write_bytes(png())
    for finding in run(tmp_path):
        assert "\x1b" not in finding.path
        for command in finding.commands:
            assert "\x1b" not in command
            assert "; touch pwned;" not in command.replace("'\"'\"'", "") or "'" in command


def test_commands_quote_paths_with_spaces(tmp_path):
    (tmp_path / "my file.png").write_bytes(png())
    command = next(c for f in run(tmp_path) for c in f.commands if c.startswith("exiftool"))
    assert "'" in command and "my file.png" in command


def test_named_pipes_are_skipped_without_hanging(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "a.txt").write_text("flag{after_pipe}")
    assert any(f.title == "flag{after_pipe}" for f in run(tmp_path))


def test_missing_path_is_explained(tmp_path):
    with pytest.raises(ScanError, match="Can't find"):
        run(tmp_path / "absent")


def test_unreadable_file_is_reported(tmp_path):
    secret = tmp_path / "locked.txt"
    secret.write_text("x")
    secret.chmod(0)
    try:
        if os.access(secret, os.R_OK):
            pytest.skip("running as a user who can read anything")
        assert "Couldn't read this" in titles(run(tmp_path))
    finally:
        secret.chmod(0o600)


def test_file_limit_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr("athena.tools.ctf.scan.MAX_FILES", 3)
    for index in range(5):
        (tmp_path / f"{index}.txt").write_text("x")
    assert "Stopped after 3 files" in titles(run(tmp_path))
    assert MAX_FILES > 3


def test_large_file_is_only_partly_read_and_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr("athena.tools.ctf.scan.MAX_READ_BYTES", 10)
    (tmp_path / "big.txt").write_text("x" * 100)
    assert "Only the start of this was read" in titles(run(tmp_path))


def test_cancelling_stops_the_scan(tmp_path):
    for index in range(50):
        (tmp_path / f"{index}.txt").write_text("flag{a_b}")
    cancel = threading.Event()
    results = analyze_path(str(tmp_path), "", cancel)
    next(results)
    cancel.set()
    assert len(list(results)) < 5


def test_skipped_folders_and_git_repository(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "a.txt").write_text("flag{in_modules}")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("flag{in_git}")
    found = run(tmp_path)
    assert not by_kind(found, "flag")
    assert "Contains a git repository" in titles(found)


def test_empty_file_and_empty_folder(tmp_path):
    (tmp_path / "empty").write_text("")
    assert run(tmp_path) == []


# ---- overview


def test_overview_guesses_from_clues_and_gives_steps():
    findings = [
        Finding("a", "clue", "pwn", "x"),
        Finding("a", "clue", "pwn", "y"),
        Finding("b", "tip", "misc", "z"),
    ]
    overview = summarise(findings)
    assert overview[0].title == "Could be binary exploitation (pwn)"
    assert "guess" in overview[0].detail
    assert "VM or container" in overview[0].detail


def test_nothing_to_go_on_gives_no_overview():
    assert summarise([]) == []


def test_every_file_type_has_an_analyzer():
    from athena.tools.ctf.identify import MAGICS

    for _magic, kind in MAGICS:
        assert kind in analyzers.ANALYZERS, kind
