"""Static analysis of media files for hidden data. Files are only read, never played or run."""

import io
import shlex
import struct
import warnings
from dataclasses import dataclass

from PIL import ExifTags, Image, UnidentifiedImageError

from athena.core.findings import Finding
from athena.core.sanitize import sanitize
from athena.domains.ctf.flags import DELEGATE_MIN_BYTES, find_flags
from athena.domains.ctf.media import walk_png
from athena.tools.steg.bits import bits_to_bytes, inspect, lsb_bytes

CATEGORY = "stego"
MAX_PIXELS = 40_000_000
MAX_FRAMES = 200_000
EVENNESS_THRESHOLD = 1.2
EXIF_TAGS = (
    "Artist",
    "Copyright",
    "DateTime",
    "ImageDescription",
    "Make",
    "Model",
    "Software",
    "UserComment",
    "XPComment",
    "XPTitle",
)
EMBEDDED = (
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"%PDF-", "PDF"),
    (b"\x7fELF", "ELF binary"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
)
MP3_BITRATES_V1 = (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320)
MP3_BITRATES_V2 = (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160)
MP3_RATES = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000), 0: (11025, 12000, 8000)}
ID3_TEXT_NAMES = {
    "TIT2": "Title",
    "TPE1": "Artist",
    "TALB": "Album",
    "TYER": "Year",
    "TDRC": "Date",
    "TXXX": "Custom text",
    "COMM": "Comment",
    "USLT": "Lyrics",
    "WXXX": "Custom link",
}
MP4_PADDING_ATOMS = {b"free", b"skip", b"wide", b"uuid"}


@dataclass(frozen=True)
class Media:
    absolute: str
    relative: str
    data: bytes
    size: int
    prefix: str = ""
    # Checks the steg recipes are doing instead, like "flags".
    delegate: frozenset[str] = frozenset()

    def finding(
        self, kind: str, title: str, detail: str = "", *commands: str, rule: str = ""
    ) -> Finding:
        return Finding(
            self.relative, kind, CATEGORY, sanitize(title), sanitize(detail), commands, rule=rule
        )

    def clue(self, title: str, detail: str = "", *commands: str, rule: str = "") -> Finding:
        return self.finding("clue", title, detail, *commands, rule=rule)

    def tip(self, title: str, detail: str = "", *commands: str, rule: str = "") -> Finding:
        return self.finding("tip", title, detail, *commands, rule=rule)

    def command(self, template: str) -> str:
        return template.format(file=sanitize(shlex.quote(self.absolute)))


def kind_of(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"BM"):
        return "bmp"
    if data.startswith(b"ID3") or (len(data) > 1 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0):
        return "mp3"
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data[4:8] == b"ftyp":
        return "mp4"
    if data[:4] == b"\x1a\x45\xdf\xa3":
        return "matroska"
    if data[:4] == b"RIFF" and data[8:12] == b"AVI ":
        return "avi"
    return None


def analyze(media: Media, kind: str) -> list[Finding]:
    return [*_common(media), *ANALYZERS[kind](media)]


def _common(media: Media) -> list[Finding]:
    # The flags recipe searches large files far faster, outside Python.
    recipe_does_it = "flags" in media.delegate and len(media.data) >= DELEGATE_MIN_BYTES
    hits = [] if recipe_does_it else find_flags(media.data, media.prefix)
    results = [
        media.finding("flag", hit.value, f"Found as {hit.how}. Check it before submitting.")
        for hit in hits
    ]
    for signature, label in EMBEDDED:
        offset = media.data.find(signature, 1)
        if offset != -1:
            results.append(
                media.clue(
                    f"{label} hidden at offset {offset}",
                    "Another file's signature appears inside this one.",
                    media.command("binwalk {file}"),
                    media.command(f"dd if={{file}} bs=1 skip={offset} of=carved.bin"),
                    rule="ctf.media.embedded",
                )
            )
    return results


def _hidden_findings(media: Media, data: bytes, how: str) -> list[Finding]:
    results = []
    for item in inspect(data, how, media.prefix):
        if item.kind == "flag":
            results.append(
                media.finding("flag", item.value, f"Found in {item.how}. Check it first.")
            )
        elif item.kind == "file":
            results.append(
                media.clue(f"{item.value} hidden in {item.how}", "A file's signature starts here.")
            )
        else:
            results.append(
                media.clue(
                    f"Readable text in {item.how}", f"Normal data rarely has this:\n{item.value}"
                )
            )
    return results


# ---- images


def _open_image(media: Media) -> tuple[Image.Image | None, Finding | None]:
    try:
        image = Image.open(io.BytesIO(media.data))
    except (OSError, UnidentifiedImageError, ValueError, SyntaxError, Image.DecompressionBombError):
        return None, media.clue("Couldn't decode this image", "It may be damaged on purpose.")
    width, height = image.size
    if width * height > MAX_PIXELS:
        limit = media.finding(
            "warning", f"Skipped pixel checks: {width} x {height}", "The image is very large."
        )
        return None, limit
    return image, None


def analyze_image(media: Media) -> list[Finding]:
    results = _structure_findings(media)
    image, problem = _open_image(media)
    if problem:
        results.append(problem)
    if image is not None:
        results.append(_about_image(media, image))
        results += _exif_findings(media, image)
        results += _pixel_findings(media, image)
    results.append(_image_tip(media))
    return results


_MODES = {
    "1": "black and white, 1 bit per pixel",
    "L": "greyscale, one channel",
    "LA": "greyscale with transparency. The alpha channel can hide a picture or data",
    "P": "palette (indexed colours). Data can hide in the palette itself, or in two palette "
    "entries that look the same",
    "PA": "palette with transparency",
    "RGB": "full colour, with red, green and blue channels",
    "RGBA": "full colour with transparency. The alpha channel can hide a picture or data",
    "CMYK": "print colours (CMYK), which is unusual for a challenge image",
    "I;16": "16-bit greyscale, which has room for more hidden bits than usual",
}
_FORMATS = {
    "JPEG": (
        "JPEG is lossy, so data isn't hidden in pixel bits. Tools like steghide hide it in the "
        "compression instead. Also check the comment and EXIF fields, and anything after the "
        "end-of-image marker.",
        ("steghide info {file}", "stegseek {file} rockyou.txt", "exiftool {file}"),
    ),
    "PNG": (
        "PNG is lossless, so the lowest bits of each pixel can hold data. Also check the chunks "
        "for text or a wrong CRC: a changed height in the IHDR chunk can hide the bottom of the "
        "picture.",
        ("zsteg -a {file}", "pngcheck -vt {file}", "exiftool {file}"),
    ),
    "BMP": (
        "BMP stores pixels uncompressed, so the lowest bits are a classic hiding place. "
        "steghide also supports BMP.",
        ("zsteg -a {file}", "steghide info {file}"),
    ),
    "GIF": (
        "GIF uses a palette and can have several frames. Look at each frame, and at the palette.",
        ("exiftool {file}", "convert {file} frame_%d.png"),
    ),
}


def _about_image(media: Media, image: Image.Image) -> Finding:
    """What kind of image this is, and what that means for where data could hide."""
    width, height = image.size
    mode = _MODES.get(image.mode, f"colour mode {image.mode}")
    lines = [f"{width} x {height} pixels, {mode}."]
    advice, tools = _FORMATS.get(image.format or "", ("", ()))
    if advice:
        lines.append(advice)
    frames = getattr(image, "n_frames", 1)
    if frames > 1:
        lines.append(f"It has {frames} frames. Each one can hold something different.")
    if max(width, height) >= 5 * max(1, min(width, height)):
        lines.append(
            "It's very wide or very tall. If it looks cut off, its real height may have been "
            "changed to hide part of it."
        )
    return media.tip(
        f"About this image: {width} x {height} {image.format or 'image'}",
        " ".join(lines),
        *(media.command(tool) for tool in tools),
    )


def _structure_findings(media: Media) -> list[Finding]:
    data = media.data
    results = []
    if data.startswith(b"\x89PNG"):
        chunks, end = walk_png(data)
        for chunk in chunks:
            label = sanitize(chunk.name.decode("latin-1"))
            if not chunk.checksum_ok:
                detail = "The stored checksum doesn't match this section."
                if chunk.name == b"IHDR":
                    detail = "The width or height may have been changed to hide part of the image."
                results.append(media.clue(f"Bad checksum in the {label} chunk", detail))
            if chunk.name in (b"tEXt", b"iTXt", b"zTXt"):
                text = chunk.body[:400].decode("utf-8", "replace").replace("\x00", ": ")
                results.append(media.clue("Text stored in the image", text))
        known = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"iTXt", b"zTXt", b"gAMA", b"cHRM"}
        known |= {b"sRGB", b"pHYs", b"bKGD", b"tIME", b"iCCP", b"sBIT", b"tRNS", b"eXIf", b"hIST"}
        unusual = sorted({chunk.name for chunk in chunks} - known)
        if unusual:
            names = ", ".join(name.decode("latin-1") for name in unusual)
            results.append(media.clue(f"Unusual PNG chunks: {names}", "Look at what they contain."))
        if end is not None and end < len(data):
            results.append(_trailing(media, end, len(data) - end))
    elif data.startswith(b"\xff\xd8"):
        end = data.rfind(b"\xff\xd9")
        if end != -1 and end + 2 < len(data):
            results.append(_trailing(media, end + 2, len(data) - end - 2))
        start = data.find(b"\xff\xfe")
        if start != -1 and start + 4 < len(data):
            length = struct.unpack_from(">H", data, start + 2)[0]
            comment = data[start + 4 : start + 2 + length]
            if comment:
                results.append(media.clue("JPEG comment", comment[:400].decode("latin-1")))
    return results


def _trailing(media: Media, offset: int, length: int) -> Finding:
    return media.clue(
        f"{length} bytes after the end of the file's real data",
        "Players and viewers ignore data here, which makes it a classic hiding place.",
        media.command(f"dd if={{file}} bs=1 skip={offset} of=trailing.bin"),
        rule="ctf.media.trailing_data",
    )


def _exif_findings(media: Media, image: Image.Image) -> list[Finding]:
    try:
        exif = image.getexif()
    except (OSError, ValueError, SyntaxError, struct.error):
        return []
    if not exif:
        return []
    names = {ExifTags.TAGS.get(tag, ""): value for tag, value in exif.items()}
    lines = [
        f"{name}: {str(names[name])[:200]}"
        for name in EXIF_TAGS
        if name in names and str(names[name]).strip()
    ]
    results = []
    if lines:
        results.append(
            media.clue("Metadata in the image", "\n".join(lines), media.command("exiftool {file}"))
        )
    if "GPSInfo" in names:
        results.append(
            media.clue(
                "Location data in the image",
                "Its EXIF data has GPS fields.",
                media.command("exiftool -gps:all {file}"),
            )
        )
    return results


def _pixel_findings(media: Media, image: Image.Image) -> list[Finding]:
    if image.format not in ("PNG", "BMP", "GIF"):
        return []
    try:
        with warnings.catch_warnings():
            # PIL warns about some palette images. It's harmless, and would clutter the output.
            warnings.simplefilter("ignore")
            converted = image.convert("RGBA" if "A" in image.getbands() else "RGB")
        raw = converted.tobytes()
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        return []
    bands = converted.getbands()
    count = len(bands)
    channels = {band: raw[index::count] for index, band in enumerate(bands)}
    results: list[Finding] = []
    # PIL drops the alpha channel in C, far faster than filtering the bytes in Python.
    orders = {"RGB": converted.convert("RGB").tobytes() if count == 4 else raw}
    orders.update({band: channels[band] for band in bands})
    for name, samples in orders.items():
        results += _hidden_findings(media, lsb_bytes(samples), f"the lowest bits of {name}")
    if "A" in channels and len(set(channels["A"])) > 1:
        results.append(
            media.clue(
                "The alpha channel varies", "Transparency can hold hidden data or a hidden picture."
            )
        )
    even = _even_channels(bands, converted.histogram())
    if even:
        results.append(
            media.clue(
                f"Lowest bits look unusually even in: {', '.join(even)}",
                "Hidden data tends to even out pairs of neighbouring values. Busy images can "
                "do this naturally, so treat it only as a hint.",
            )
        )
    return results


def _even_channels(bands: tuple[str, ...], histogram: list[int]) -> list[str]:
    """histogram is PIL's: 256 counts for each band in turn, counted in C."""
    even = []
    for index, band in enumerate(bands):
        if band == "A":
            continue
        score = _pair_score(histogram[index * 256 : (index + 1) * 256])
        if score is not None and score < EVENNESS_THRESHOLD:
            even.append(band)
    return even


def _pair_score(counts: list[int]) -> float | None:
    """Compare each pair of values that differ only in the lowest bit, as in a chi-square attack."""
    total = 0.0
    pairs = 0
    for value in range(0, 256, 2):
        first, second = counts[value], counts[value + 1]
        if first + second < 10:
            continue
        expected = (first + second) / 2
        total += (first - expected) ** 2 / expected
        pairs += 1
    if pairs < 8:
        return None
    return total / pairs


def _image_tip(media: Media) -> Finding:
    if media.data.startswith(b"\xff\xd8"):
        detail = "JPEG hides data in its compression, which Athena can't read. Try these tools."
        tools = ("steghide info {file}", "stegseek {file} rockyou.txt", "exiftool {file}")
    else:
        detail = "Athena read the lowest bit only. Try other bits and orders with these tools."
        tools = ("zsteg -a {file}", "exiftool {file}", "pngcheck -v {file}")
    return media.tip("Other tools to try", detail, *[media.command(tool) for tool in tools])


# ---- MP3


def analyze_mp3(media: Media) -> list[Finding]:
    data = media.data
    results: list[Finding] = []
    start = 0
    if data.startswith(b"ID3") and len(data) >= 10:
        start, tags = _parse_id3(media)
        results += tags
    if len(data) >= 128 and data[-128:-125] == b"TAG":
        text = sanitize(data[-125:-30].decode("latin-1").replace("\x00", " ")).strip()
        comment = sanitize(data[-31:-1].decode("latin-1").replace("\x00", " ")).strip()
        if text or comment:
            results.append(media.clue("Older ID3v1 tag", f"{text}\nComment: {comment}"))
    results += _walk_mp3_frames(media, start)
    results.append(
        media.tip(
            "Other tools to try",
            "Also view the spectrogram in Audacity or Sonic Visualiser, and listen for Morse. "
            "MP3Stego and DeepSound hide data inside the audio itself.",
            media.command("exiftool {file}"),
            media.command("sox {file} -n spectrogram -o spectrogram.png"),
        )
    )
    return results


def _parse_id3(media: Media) -> tuple[int, list[Finding]]:
    data = media.data
    version = data[3]
    size = _synchsafe(data[6:10])
    end = min(10 + size, len(data))
    offset = 10
    results = []
    lines = []
    while offset + 10 <= end:
        name = data[offset : offset + 4]
        if not name.strip(b"\x00") or not name.isalnum():
            break
        raw = data[offset + 4 : offset + 8]
        length = _synchsafe(raw) if version >= 4 else struct.unpack(">I", raw)[0]
        if length <= 0 or offset + 10 + length > end:
            break
        body = data[offset + 10 : offset + 10 + length]
        label = name.decode("latin-1")
        if label in ID3_TEXT_NAMES:
            lines.append(f"{ID3_TEXT_NAMES[label]}: {_id3_text(body)[:200]}")
        elif label == "APIC":
            results.append(
                media.clue(
                    f"Picture embedded in the tags ({length} bytes)",
                    "Extract and analyse it as an image.",
                    media.command("ffmpeg -i {file} -an -c:v copy cover.jpg"),
                    rule="ctf.media.tag_picture",
                )
            )
        elif label == "GEOB":
            results.append(
                media.clue(
                    f"File embedded in the tags ({length} bytes)",
                    "ID3 GEOB frames can hold any file.",
                    media.command("exiftool -b -GEOB {file}"),
                    rule="ctf.media.tag_file",
                )
            )
        elif label == "PRIV":
            results.append(
                media.clue(
                    f"Private data in the tags ({length} bytes)", body[:200].decode("latin-1")
                )
            )
        offset += 10 + length
    if lines:
        results.insert(0, media.clue("MP3 tags", "\n".join(lines)))
    return end, results


def _synchsafe(raw: bytes) -> int:
    value = 0
    for byte in raw:
        value = value << 7 | byte & 0x7F
    return value


def _id3_text(body: bytes) -> str:
    if not body:
        return ""
    encoding = {0: "latin-1", 1: "utf-16", 2: "utf-16-be", 3: "utf-8"}.get(body[0], "latin-1")
    try:
        return body[1:].decode(encoding, "replace").replace("\x00", " ").strip()
    except (UnicodeError, LookupError):
        return body[1:].decode("latin-1").replace("\x00", " ").strip()


def _walk_mp3_frames(media: Media, start: int) -> list[Finding]:
    data = media.data
    tail = len(data) - 128 if len(data) >= 128 and data[-128:-125] == b"TAG" else len(data)
    offset = start
    frames = 0
    seconds = 0.0
    private: list[int] = []
    copyright_bits: list[int] = []
    gaps = 0
    last_end = start
    while offset + 4 <= tail and frames < MAX_FRAMES:
        frame = _mp3_frame(data, offset)
        if frame is None:
            next_sync = _next_sync(data, offset + 1, tail)
            if next_sync is None:
                break
            gaps += next_sync - offset
            offset = next_sync
            continue
        length, frame_seconds = frame
        private.append(data[offset + 2] & 1)
        copyright_bits.append(data[offset + 3] >> 3 & 1)
        seconds += frame_seconds
        frames += 1
        offset += length
        last_end = offset
    results: list[Finding] = []
    if frames:
        results.append(
            media.tip(
                f"About this audio: MP3, about {seconds:.0f} seconds",
                f"{frames} frames. Data can hide in the tags, between frames, or in the sound "
                "itself: look at a spectrogram for pictures or text, and listen for Morse or "
                "SSTV tones.",
                media.command("exiftool {file}"),
                media.command("sox {file} -n spectrogram -o spectrogram.png"),
            )
        )
    if gaps:
        results.append(
            media.clue(
                f"{gaps} bytes between audio frames",
                "Players skip bytes here, so data can be hidden.",
            )
        )
    if last_end < tail and frames:
        results.append(_trailing(media, last_end, tail - last_end))
    for name, bits in (("private bits", private), ("copyright bits", copyright_bits)):
        if 0 < sum(bits) < len(bits):
            results.append(
                media.clue(
                    f"Frame {name} vary",
                    "Encoders normally set these the same throughout, so they may carry a message.",
                )
            )
            results += _hidden_findings(media, bits_to_bytes(bits), f"the frame {name}")
    return results


def _next_sync(data: bytes, start: int, end: int) -> int | None:
    offset = data.find(b"\xff", start, end)
    while offset != -1 and offset + 1 < end:
        if _mp3_frame(data, offset) is not None:
            return offset
        offset = data.find(b"\xff", offset + 1, end)
    return None


def _mp3_frame(data: bytes, offset: int) -> tuple[int, float] | None:
    if offset + 4 > len(data) or data[offset] != 0xFF or data[offset + 1] & 0xE0 != 0xE0:
        return None
    version = data[offset + 1] >> 3 & 3
    layer = data[offset + 1] >> 1 & 3
    bitrate_index = data[offset + 2] >> 4
    rate_index = data[offset + 2] >> 2 & 3
    padding = data[offset + 2] >> 1 & 1
    if version == 1 or layer != 1 or bitrate_index in (0, 15) or rate_index == 3:
        return None
    rate = MP3_RATES[version][rate_index]
    table = MP3_BITRATES_V1 if version == 3 else MP3_BITRATES_V2
    bitrate = table[bitrate_index] * 1000
    samples = 1152 if version == 3 else 576
    return samples // 8 * bitrate // rate + padding, samples / rate


# ---- WAV


def analyze_wav(media: Media) -> list[Finding]:
    data = media.data
    results = []
    offset = 12
    bits = None
    pcm = b""
    while offset + 8 <= len(data):
        name = data[offset : offset + 4]
        length = struct.unpack_from("<I", data, offset + 4)[0]
        body = data[offset + 8 : offset + 8 + length]
        if name == b"fmt " and len(body) >= 16:
            channels, rate = struct.unpack_from("<HI", body, 2)
            bits = struct.unpack_from("<H", body, 14)[0]
            results.append(
                media.tip(
                    f"About this audio: WAV, {channels} channels, {rate} Hz, {bits}-bit",
                    "WAV is uncompressed, so the lowest bit of each sample can hold data. Also "
                    "look at a spectrogram for pictures or text, and listen for Morse, DTMF or "
                    "SSTV tones. steghide supports WAV too.",
                    media.command("sox {file} -n spectrogram -o spectrogram.png"),
                    media.command("steghide info {file}"),
                )
            )
        elif name == b"data":
            pcm = body
        elif name not in (b"LIST", b"fact", b"PEAK", b"JUNK"):
            results.append(
                media.clue(
                    f"Unusual WAV chunk: {sanitize(name.decode('latin-1'))}",
                    body[:200].decode("latin-1"),
                )
            )
        elif name == b"LIST":
            results.append(
                media.clue("WAV metadata", body[:300].decode("latin-1").replace("\x00", " "))
            )
        offset += 8 + length + length % 2
    end_of_chunks = offset
    if end_of_chunks < len(data):
        results.append(_trailing(media, end_of_chunks, len(data) - end_of_chunks))
    if pcm and bits in (8, 16, 24, 32):
        width = bits // 8
        results += _hidden_findings(
            media, lsb_bytes(pcm[::width]), "the lowest bits of the samples"
        )
    results.append(
        media.tip(
            "Other tools to try",
            "View the spectrogram, as pictures and text can be drawn in it, and listen for Morse.",
            media.command("sox {file} -n spectrogram -o spectrogram.png"),
            media.command("exiftool {file}"),
            media.command("steghide info {file}"),
        )
    )
    return results


# ---- video


def analyze_mp4(media: Media) -> list[Finding]:
    results = []
    data = media.data
    offset = 0
    atoms: list[bytes] = []
    end = None
    while offset + 8 <= len(data):
        size, name = struct.unpack_from(">I4s", data, offset)
        header = 8
        if size == 1:
            if offset + 16 > len(data):
                break
            size = struct.unpack_from(">Q", data, offset + 8)[0]
            header = 16
        elif size == 0:
            size = media.size - offset
        valid_name = name.replace(b"\xa9", b"").isascii() and name.replace(b"\xa9", b"").isalnum()
        # A section can't really extend past the end of the file, so this isn't one.
        if size < header or offset + size > media.size or not valid_name:
            end = offset
            break
        atoms.append(name)
        if name in MP4_PADDING_ATOMS and size - header >= 1024:
            results.append(
                media.clue(
                    f"Large {sanitize(name.decode('latin-1'))} section ({size} bytes)",
                    "Sections like this are skipped by players, so data can be hidden.",
                )
            )
        if name == b"moov":
            results += _moov_findings(media, data[offset + header : offset + size])
        offset += size
    if end is not None and end < media.size:
        results.append(_trailing(media, end, media.size - end))
    elif offset < media.size and offset <= len(data):
        results.append(_trailing(media, offset, media.size - offset))
    names = ", ".join(dict.fromkeys(sanitize(name.decode("latin-1")) for name in atoms))
    results.insert(0, media.clue("MP4 or MOV video", f"Sections: {names}"))
    return results + [_video_tip(media)]


def _moov_findings(media: Media, moov: bytes) -> list[Finding]:
    results = []
    position = moov.find(b"mvhd")
    if position != -1 and position + 24 <= len(moov):
        version = moov[position + 4]
        try:
            if version == 0:
                scale, duration = struct.unpack_from(">II", moov, position + 16)
            else:
                scale = struct.unpack_from(">I", moov, position + 24)[0]
                duration = struct.unpack_from(">Q", moov, position + 28)[0]
        except struct.error:
            scale, duration = 0, 0
        if scale:
            results.append(
                media.tip(
                    f"About this video: about {duration / scale:.0f} seconds",
                    "Check every stream, the tags, and data after the last box. Single frames can "
                    "hide text: extract a few and look at them.",
                    media.command("ffprobe -hide_banner {file}"),
                    media.command("ffmpeg -i {file} -vf fps=1 frame_%04d.png"),
                )
            )
    tracks = moov.count(b"trak")
    if tracks:
        results.append(
            media.clue(
                f"{tracks} tracks in the video",
                "Check every audio and subtitle track, not just the main one.",
            )
        )
    if b"udta" in moov or b"\xa9cmt" in moov:
        results.append(
            media.clue(
                "Video has user metadata",
                "Check its tags.",
                media.command("ffprobe -show_format {file}"),
            )
        )
    return results


def analyze_matroska(media: Media) -> list[Finding]:
    results = [
        media.tip(
            "About this video: Matroska or WebM",
            "Matroska can hold extra streams, subtitles and attached files. List them all, and "
            "extract any attachments.",
            media.command("ffprobe -hide_banner {file}"),
            media.command("mkvinfo {file}"),
        )
    ]
    if b"\x19\x41\xa4\x69" in media.data:
        results.append(
            media.clue(
                "File attached to the video",
                "Matroska files can contain attachments.",
                media.command("mkvmerge -i {file}"),
            )
        )
    if b"S_TEXT" in media.data:
        results.append(
            media.clue(
                "Has subtitle tracks",
                "Hidden text often sits here.",
                media.command("ffmpeg -i {file} subtitles.srt"),
            )
        )
    return results + [_video_tip(media)]


def analyze_avi(media: Media) -> list[Finding]:
    about = media.tip(
        "About this video: AVI",
        "AVI is a RIFF file, like WAV. Look for extra chunks and streams, and data after the end.",
        media.command("ffprobe -hide_banner {file}"),
    )
    return [about, _video_tip(media)]


def _video_tip(media: Media) -> Finding:
    return media.tip(
        "Other tools to try",
        "Check single frames for a flash of text or a QR code, and analyse the audio by itself. "
        "Athena's Screen tool can read QR codes from a frame.",
        media.command("ffprobe -show_streams {file}"),
        media.command("ffmpeg -i {file} frames_%05d.png"),
        media.command("ffmpeg -i {file} -vn audio.wav"),
    )


ANALYZERS = {
    "png": analyze_image,
    "jpeg": analyze_image,
    "gif": analyze_image,
    "bmp": analyze_image,
    "mp3": analyze_mp3,
    "wav": analyze_wav,
    "mp4": analyze_mp4,
    "matroska": analyze_matroska,
    "avi": analyze_avi,
}
