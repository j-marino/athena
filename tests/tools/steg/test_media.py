import io
import os
import random
import struct
import subprocess
import wave

import pytest
from PIL import Image
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.tools.steg.scan import MAX_FILES, StegError, analyze_path
from athena.tools.steg.suggest import ANALYZE, suggest

FLAG = "flag{hidden_in_the_bits}"


def run(path, prefix=""):
    return list(analyze_path(str(path), prefix))


def titles(findings):
    return [finding.title for finding in findings]


def flags(findings):
    return [finding.title for finding in findings if finding.kind == "flag"]


def to_bits(data):
    return [int(bit) for byte in data for bit in f"{byte:08b}"]


def lsb_png(tmp_path, message=None, mode="RGB", name="a.png"):
    """Hide a message the way a CTF author would: in the lowest bit of each colour value."""
    rng = random.Random(1)
    width, height = 64, 64
    size = width * height * len(mode)
    values = bytearray(rng.randrange(256) & 0xFE for _ in range(size))
    bits = to_bits(message or FLAG.encode())
    for index, bit in enumerate(bits):
        values[index] |= bit
    image = Image.frombytes(mode, (width, height), bytes(values))
    path = tmp_path / name
    image.save(path, "PNG")
    return path


def plain_png(**kwargs):
    buffer = io.BytesIO()
    pixels = bytes((x * 3) % 256 for x in range(16 * 16 * 3))
    Image.frombytes("RGB", (16, 16), pixels).save(buffer, "PNG", **kwargs)
    return buffer.getvalue()


# ---- images


def test_flag_in_the_lowest_bits_of_a_png_is_found(tmp_path):
    assert FLAG in flags(run(lsb_png(tmp_path)))


def test_flag_in_one_colour_channel_is_found(tmp_path):
    rng = random.Random(2)
    values = bytearray(rng.randrange(256) & 0xFE for _ in range(64 * 64 * 3))
    for index, bit in enumerate(to_bits(FLAG.encode())):
        values[index * 3 + 1] |= bit
    path = tmp_path / "g.png"
    Image.frombytes("RGB", (64, 64), bytes(values)).save(path, "PNG")
    found = run(path)
    assert FLAG in flags(found)
    assert any("lowest bits of G" in f.detail for f in found if f.kind == "flag")


def test_readable_text_in_the_lowest_bits_is_reported(tmp_path):
    found = run(lsb_png(tmp_path, b"the password is swordfish and it is long"))
    assert any(title.startswith("Readable text") for title in titles(found))


def test_file_hidden_in_the_lowest_bits_is_reported(tmp_path):
    assert any(
        "ZIP archive hidden in" in t for t in titles(run(lsb_png(tmp_path, b"PK\x03\x04abc")))
    )


def test_custom_prefix_in_the_lowest_bits(tmp_path):
    path = lsb_png(tmp_path, b"myctf.x{custom_hidden}")
    assert "myctf.x{custom_hidden}" in flags(run(path, "myctf.x"))


def test_plain_image_has_no_flags_or_hidden_text(tmp_path):
    path = tmp_path / "a.png"
    path.write_bytes(plain_png())
    found = run(path)
    assert flags(found) == []
    assert not any(title.startswith("Readable text") for title in titles(found))


def test_varying_alpha_is_noticed(tmp_path):
    values = bytes(x % 256 for x in range(16 * 16 * 4))
    path = tmp_path / "a.png"
    Image.frombytes("RGBA", (16, 16), values).save(path, "PNG")
    assert "The alpha channel varies" in titles(run(path))


def test_exif_metadata_and_location(tmp_path):
    image = Image.new("RGB", (8, 8))
    exif = image.getexif()
    exif[0x010E] = "secret description"
    exif.get_ifd(0x8825)[1] = "N"
    path = tmp_path / "a.jpg"
    image.save(path, "JPEG", exif=exif)
    found = run(path)
    metadata = next(f for f in found if f.title == "Metadata in the image")
    assert "secret description" in metadata.detail
    assert "Location data in the image" in titles(found)


def test_trailing_data_changed_size_and_unusual_chunks(tmp_path):
    path = tmp_path / "t.png"
    path.write_bytes(plain_png() + b"hello")
    assert any("5 bytes after" in t for t in titles(run(path)))
    tampered = bytearray(plain_png())
    tampered[16:20] = struct.pack(">I", 99)
    path.write_bytes(bytes(tampered))
    assert any("width or height" in f.detail for f in run(path))


def test_jpeg_gets_jpeg_tools_and_no_bit_reading(tmp_path):
    path = tmp_path / "a.jpg"
    Image.new("RGB", (8, 8), "red").save(path, "JPEG", comment=b"a jpeg comment")
    found = run(path)
    assert "JPEG comment" in titles(found)
    assert any("steghide" in c for f in found for c in f.commands)


def test_huge_dimensions_skip_pixel_checks_without_decoding(tmp_path):
    header = b"\x89PNG\r\n\x1a\n"
    import zlib

    body = struct.pack(">IIBBBBB", 50000, 50000, 8, 2, 0, 0, 0)
    chunk = struct.pack(">I", len(body)) + b"IHDR" + body
    chunk += struct.pack(">I", zlib.crc32(b"IHDR" + body) & 0xFFFFFFFF)
    path = tmp_path / "bomb.png"
    path.write_bytes(header + chunk)
    assert any("Skipped pixel checks" in t or "Couldn't decode" in t for t in titles(run(path)))


@pytest.mark.parametrize("data", [b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF89a", b"BM"])
def test_damaged_images_never_crash(tmp_path, data):
    path = tmp_path / "broken"
    path.write_bytes(data + b"\x00" * 20)
    run(path)


# ---- MP3


def mp3_frame(private=0, copyright_bit=0):
    # MPEG1 Layer III, 128 kbps, 44100 Hz: each frame is 417 bytes.
    header = bytes((0xFF, 0xFB, 0x90 | private, 0x00 | copyright_bit << 3))
    return header + b"\x00" * 413


def id3_tag(frames):
    body = b""
    for name, content in frames:
        body += name + struct.pack(">I", len(content)) + b"\x00\x00" + content
    size = len(body)
    synchsafe = bytes(((size >> shift) & 0x7F) for shift in (21, 14, 7, 0))
    return b"ID3\x03\x00\x00" + synchsafe + body


def write_mp3(tmp_path, data, name="a.mp3"):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_mp3_tags_and_duration(tmp_path):
    tag = id3_tag([(b"TIT2", b"\x00My title"), (b"COMM", b"\x00engsecret comment")])
    found = run(write_mp3(tmp_path, tag + mp3_frame() * 100))
    tags = next(f for f in found if f.title == "MP3 tags")
    assert "My title" in tags.detail and "secret comment" in tags.detail
    about = [f for f in found if f.title.startswith("About this audio: MP3")]
    assert about and about[0].detail.startswith("100 frames")


def test_flag_in_an_mp3_tag(tmp_path):
    tag = id3_tag([(b"COMM", b"\x00flag{in_a_tag}")])
    assert "flag{in_a_tag}" in flags(run(write_mp3(tmp_path, tag + mp3_frame())))


def test_picture_and_file_embedded_in_tags(tmp_path):
    tag = id3_tag(
        [(b"APIC", b"\x00image/png\x00\x00\x00data"), (b"GEOB", b"\x00x\x00y\x00\x00data")]
    )
    found = titles(run(write_mp3(tmp_path, tag + mp3_frame())))
    assert any("Picture embedded" in t for t in found)
    assert any("File embedded" in t for t in found)


def test_data_after_and_between_frames(tmp_path):
    trailing = run(write_mp3(tmp_path, mp3_frame() * 3 + b"\x01\x02hidden" * 3))
    assert any("after the end" in t for t in titles(trailing))
    between = run(write_mp3(tmp_path, mp3_frame() + b"\x01" * 30 + mp3_frame()))
    assert "30 bytes between audio frames" in titles(between)


def test_message_in_the_frame_private_bits_is_read(tmp_path):
    bits = to_bits(FLAG.encode())
    frames = b"".join(mp3_frame(private=bit) for bit in bits)
    found = run(write_mp3(tmp_path, frames))
    assert "Frame private bits vary" in titles(found)
    assert FLAG in flags(found)


def test_clean_mp3_has_no_false_alarms(tmp_path):
    found = run(write_mp3(tmp_path, mp3_frame() * 50))
    assert not any("vary" in t or "between" in t or "after the end" in t for t in titles(found))


@pytest.mark.parametrize(
    "data", [b"ID3", b"ID3\x04\x00\x00\xff\xff\xff\xff", b"\xff\xfb\x90\x00", b"\xff\xff\xff\xff"]
)
def test_damaged_mp3s_never_crash(tmp_path, data):
    run(write_mp3(tmp_path, data + b"\xff" * 40))


# ---- WAV


def write_wav(path, samples, width=2, extra=b""):
    with wave.open(str(path), "wb") as output:
        output.setnchannels(1)
        output.setsampwidth(width)
        output.setframerate(8000)
        output.writeframes(samples)
    if extra:
        with path.open("ab") as output:
            output.write(extra)


def test_flag_in_the_lowest_bits_of_wav_samples(tmp_path):
    rng = random.Random(3)
    bits = to_bits(FLAG.encode())
    samples = bytearray()
    for index in range(4000):
        value = rng.randrange(0, 60000) & ~1
        if index < len(bits):
            value |= bits[index]
        samples += struct.pack("<H", value)
    path = tmp_path / "a.wav"
    write_wav(path, bytes(samples))
    found = run(path)
    assert FLAG in flags(found)
    assert any(
        title.startswith("About this audio: WAV, 1 channels, 8000 Hz, 16-bit")
        for title in titles(found)
    )


def test_clean_wav_and_8_bit(tmp_path):
    path = tmp_path / "a.wav"
    write_wav(path, b"\x10\x20" * 2000)
    assert flags(run(path)) == []
    write_wav(path, b"\x10" * 2000, width=1)
    run(path)


def test_wav_with_unusual_and_trailing_data(tmp_path):
    path = tmp_path / "a.wav"
    write_wav(path, b"\x00\x00" * 100, extra=b"secr" + struct.pack("<I", 4) + b"data")
    assert any("Unusual WAV chunk: secr" in t for t in titles(run(path)))


# ---- video


def atom(name, body=b""):
    return struct.pack(">I", 8 + len(body)) + name + body


def mp4(*extra):
    mvhd = atom(b"mvhd", b"\x00" * 4 + b"\x00" * 8 + struct.pack(">II", 1000, 90000) + b"\x00" * 80)
    moov = atom(b"moov", mvhd + atom(b"trak", b"x") + atom(b"udta", b"y"))
    return (
        atom(b"ftyp", b"isom\x00\x00\x00\x00") + moov + atom(b"mdat", b"z" * 100) + b"".join(extra)
    )


def test_mp4_structure(tmp_path):
    path = tmp_path / "a.mp4"
    path.write_bytes(mp4())
    found = titles(run(path))
    assert "MP4 or MOV video" in found
    assert "About this video: about 90 seconds" in found
    assert "1 tracks in the video" in found
    assert "Video has user metadata" in found
    assert not any("after the end" in title for title in found)


def test_data_appended_to_a_video_is_found(tmp_path):
    path = tmp_path / "a.mp4"
    path.write_bytes(mp4() + b"\xff\xfe\xfd\xfchidden data here")
    assert any("after the end" in title for title in titles(run(path)))


def test_flag_appended_to_a_video_is_found(tmp_path):
    path = tmp_path / "a.mp4"
    path.write_bytes(mp4() + b"\xff\xfe\xfd\xfcflag{after_the_video}")
    assert "flag{after_the_video}" in flags(run(path))


def test_large_padding_section_is_noticed(tmp_path):
    path = tmp_path / "a.mp4"
    path.write_bytes(mp4(atom(b"free", b"\x00" * 2048)))
    assert any("Large free section" in title for title in titles(run(path)))


def test_matroska_and_avi(tmp_path):
    mkv = tmp_path / "a.mkv"
    mkv.write_bytes(b"\x1a\x45\xdf\xa3" + b"\x00" * 20 + b"\x19\x41\xa4\x69 S_TEXT/UTF8")
    found = titles(run(mkv))
    assert "File attached to the video" in found and "Has subtitle tracks" in found
    avi = tmp_path / "a.avi"
    avi.write_bytes(b"RIFF\x10\x00\x00\x00AVI LIST")
    assert "About this video: AVI" in titles(run(avi))


@pytest.mark.parametrize(
    "data",
    [
        b"\x00\x00\x00\x00ftyp",
        b"\x00\x00\x00\x01ftyp\xff\xff\xff\xff",
        b"\xff\xff\xff\xffftypabcd",
        b"\x00\x00\x00\x08ftyp\x00\x00\x00\x02moov",
    ],
)
def test_damaged_videos_never_crash(tmp_path, data):
    path = tmp_path / "a.mp4"
    path.write_bytes(data)
    run(path)


def test_only_the_start_of_a_huge_file_is_read_and_it_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr("athena.tools.steg.scan.MAX_READ_BYTES", 20)
    path = tmp_path / "a.mp4"
    path.write_bytes(mp4())
    assert "Only the start of this was read" in titles(run(path))


# ---- safety and folders


def test_nothing_is_ever_started_and_the_folder_is_unchanged(tmp_path, monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("a process was started")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    lsb_png(tmp_path)
    (tmp_path / "a.mp4").write_bytes(mp4())
    before = sorted(path.name for path in tmp_path.iterdir())
    run(tmp_path)
    assert sorted(path.name for path in tmp_path.iterdir()) == before


def test_commands_quote_awkward_file_names(tmp_path):
    path = tmp_path / "my file; rm -rf x.png"
    path.write_bytes(plain_png())
    commands = [c for f in run(tmp_path) for c in f.commands]
    assert commands
    assert all("'" in command for command in commands)


def test_escape_codes_in_metadata_and_names_are_removed(tmp_path):
    tag = id3_tag([(b"TIT2", b"\x00evil\x1b[2Jtitle")])
    (tmp_path / "x\x1b[2Jy.mp3").write_bytes(tag + mp3_frame())
    for finding in run(tmp_path):
        assert "\x1b" not in finding.title + finding.detail + finding.path


def test_symlinks_and_pipes_are_not_followed(tmp_path):
    outside = tmp_path / "outside.png"
    outside.write_bytes(plain_png())
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.png").symlink_to(outside)
    os.mkfifo(root / "pipe.png")
    assert run(root) == []
    with pytest.raises(StegError, match="symbolic link"):
        run(root / "link.png")


def test_other_files_are_skipped_in_a_folder_and_explained_alone(tmp_path):
    (tmp_path / "notes.txt").write_text("hello")
    assert run(tmp_path) == []
    with pytest.raises(StegError, match="isn't an image"):
        run(tmp_path / "notes.txt")


def test_missing_path_and_file_limit(tmp_path, monkeypatch):
    with pytest.raises(StegError, match="Can't find"):
        run(tmp_path / "absent")
    monkeypatch.setattr("athena.tools.steg.scan.MAX_FILES", 2)
    for index in range(4):
        (tmp_path / f"{index}.txt").write_text("x")
    assert "Stopped after 2 files" in titles(run(tmp_path))
    assert MAX_FILES > 2


# ---- suggestions and command line


def test_copied_media_path_can_be_analysed(tmp_path):
    path = tmp_path / "a.png"
    path.write_bytes(plain_png())
    assert suggest(str(path))[0].action == ANALYZE
    assert suggest(str(tmp_path)) == []
    assert suggest(str(tmp_path / "missing.png")) == []
    assert suggest("not a path.png") == []


def test_command_line(tmp_path):
    runner = CliRunner()
    app = build_app(discover())
    path = lsb_png(tmp_path)
    result = runner.invoke(app, ["steg", "analyze", str(path)])
    assert FLAG in result.stdout
    assert "Use with caution" in result.stdout
    assert runner.invoke(app, ["steg", "analyze", str(tmp_path / "x")]).exit_code == 1
