"""Static analysis for each file type. Files are only ever read: never run, loaded or extracted."""

import io
import math
import re
import shlex
import struct
import tarfile
import zipfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from athena.core.sanitize import sanitize
from athena.domains.ctf.layers import FLAG_SHAPE
from athena.domains.ctf.media import walk_png
from athena.tools.ctf.findings import Finding

MAX_LISTED = 200
MAX_SHOWN = 12
EMBEDDED = (
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"%PDF-", "PDF"),
    (b"\x7fELF", "ELF binary"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
)
DANGEROUS_FUNCTIONS = ("gets", "strcpy", "strcat", "sprintf", "scanf", "read", "system", "execve")
ELF_MACHINES = {3: "x86", 8: "MIPS", 40: "ARM", 62: "x86-64", 183: "ARM64", 243: "RISC-V"}


@dataclass(frozen=True)
class FileContext:
    absolute: str
    relative: str
    data: bytes
    kind: str
    language: str | None = None

    def clue(
        self, category: str, title: str, detail: str = "", *commands: str, rule: str = ""
    ) -> Finding:
        return Finding(self.relative, "clue", category, title, detail, commands, rule=rule)

    def tip(
        self, category: str, title: str, detail: str = "", *commands: str, rule: str = ""
    ) -> Finding:
        return Finding(self.relative, "tip", category, title, detail, commands, rule=rule)

    def command(self, template: str) -> str:
        return template.format(file=sanitize(shlex.quote(self.absolute)))


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in Counter(data).values())


def index_of_coincidence(text: str) -> float | None:
    letters = [char for char in text.upper() if "A" <= char <= "Z"]
    total = len(letters)
    if total < 50:
        return None
    counts = Counter(letters)
    return sum(n * (n - 1) for n in counts.values()) / (total * (total - 1))


def embedded_data(ctx: FileContext) -> list[Finding]:
    results = []
    for signature, label in EMBEDDED:
        offset = ctx.data.find(signature, 1)
        if offset != -1 and not (label == "ZIP archive" and ctx.kind == "zip"):
            results.append(
                ctx.clue(
                    "forensics",
                    f"{label} hidden at offset {offset}",
                    "Another file's signature appears inside this one. Extract it with care.",
                    ctx.command("binwalk {file}"),
                    ctx.command(f"dd if={{file}} bs=1 skip={offset} of=carved.bin"),
                    rule="ctf.file.embedded",
                )
            )
    return results


def analyze_elf(ctx: FileContext) -> list[Finding]:
    info = _parse_elf(ctx.data)
    if info is None:
        return [ctx.clue("rev", "Damaged ELF header", "The header can't be parsed as normal.")]
    data = ctx.data
    canary = b"__stack_chk_fail" in data
    functions = [
        name
        for name in DANGEROUS_FUNCTIONS
        if re.search(rb"(?<![A-Za-z0-9_])" + name.encode() + rb"(?![A-Za-z0-9_])", data)
    ]
    facts = [
        f"{info['bits']}-bit {info['machine']}",
        "PIE on" if info["pie"] else "PIE off (fixed addresses)",
        "NX off (stack can run code)" if info["nx_off"] else "NX on",
        "canary found" if canary else "no canary",
        "has RELRO" if info["relro"] else "no RELRO",
        "stripped" if not info["symtab"] else "has symbols",
        "static" if info["static"] else "dynamic",
    ]
    results = [
        ctx.clue(
            "rev",
            f"ELF: {facts[0]}, {'stripped' if not info['symtab'] else 'with symbols'}",
            "\n".join(facts) + "\nRead from the file. Confirm with checksec.",
            ctx.command("checksec --file={file}"),
            ctx.command("strings -n 8 {file}"),
            ctx.command("ghidra {file}"),
        )
    ]
    risky = [name for name in functions if name in ("gets", "strcpy", "strcat", "sprintf", "scanf")]
    if risky:
        ideas = _pwn_ideas(info, canary)
        results.append(
            ctx.clue(
                "pwn",
                f"Risky input functions: {', '.join(risky)}",
                "These may allow a buffer overflow if the size isn't limited.\n" + ideas,
                ctx.command("gdb {file}"),
                ctx.command("ROPgadget --binary {file}"),
            )
        )
    if b"/bin/sh" in data or "system" in functions:
        results.append(
            ctx.clue(
                "pwn",
                "system or /bin/sh is present",
                "If you can control execution, these can give you a shell without shellcode.",
            )
        )
    wins = sorted(
        {
            match.decode()
            for match in re.findall(
                rb"(?<![A-Za-z0-9_])(?:win|get_?flag|print_?flag|read_?flag|backdoor|secret)"
                rb"(?![A-Za-z0-9_])",
                data,
            )
        }
    )
    if wins:
        results.append(
            ctx.clue(
                "pwn",
                f"Interesting names: {', '.join(wins)}",
                "A function like this may be the target. Find what reaches it.",
            )
        )
    return results


def _pwn_ideas(info: dict, canary: bool) -> str:
    if not canary and not info["pie"]:
        return "With no canary and no PIE, try overwriting the return address (ret2win or ROP)."
    if not canary:
        return "With no canary but PIE on, you'll likely need an address leak first."
    return "With a canary, you'll likely need to leak it first, perhaps with a format string."


def _parse_elf(data: bytes) -> dict | None:
    if len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    bits64 = data[4] == 2
    order = "<" if data[5] == 1 else ">"
    try:
        e_type, machine = struct.unpack_from(f"{order}HH", data, 16)
        if bits64:
            phoff, shoff = struct.unpack_from(f"{order}QQ", data, 32)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(f"{order}HHHH", data, 54)
        else:
            phoff, shoff = struct.unpack_from(f"{order}II", data, 28)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(f"{order}HHHH", data, 42)
    except struct.error:
        return None
    nx_off = relro = interp = False
    for index in range(min(phnum, 256)):
        offset = phoff + index * phentsize
        try:
            p_type = struct.unpack_from(f"{order}I", data, offset)[0]
            if bits64:
                flags = struct.unpack_from(f"{order}I", data, offset + 4)[0]
            else:
                flags = struct.unpack_from(f"{order}I", data, offset + 24)[0]
        except struct.error:
            break
        if p_type == 0x6474E551 and flags & 1:
            nx_off = True
        elif p_type == 0x6474E552:
            relro = True
        elif p_type == 3:
            interp = True
    symtab = False
    for index in range(min(shnum, 1024)):
        try:
            section_type = struct.unpack_from(f"{order}I", data, shoff + index * shentsize + 4)[0]
        except struct.error:
            break
        if section_type == 2:
            symtab = True
            break
    return {
        "bits": 64 if bits64 else 32,
        "machine": ELF_MACHINES.get(machine, f"machine {machine}"),
        "pie": e_type == 3,
        "nx_off": nx_off,
        "relro": relro,
        "static": not interp,
        "symtab": symtab,
    }


def analyze_pe(ctx: FileContext) -> list[Finding]:
    return [
        ctx.tip(
            "rev",
            "Windows executable",
            "Open it in Ghidra or dnSpy. If it's .NET, dnSpy recovers near-source code.",
            ctx.command("strings -n 8 {file}"),
            ctx.command("ghidra {file}"),
        )
    ]


def analyze_png(ctx: FileContext) -> list[Finding]:
    results = []
    chunks, end = walk_png(ctx.data)
    for chunk in chunks:
        if not chunk.checksum_ok:
            label = sanitize(chunk.name.decode("latin-1"))
            detail = "The stored checksum doesn't match this section."
            if chunk.name == b"IHDR":
                detail = "The width or height may have been changed to hide part of the image."
            results.append(
                ctx.clue(
                    "stego",
                    f"Bad checksum in the {label} chunk",
                    detail,
                    ctx.command("pngcheck -v {file}"),
                )
            )
        if chunk.name in (b"tEXt", b"iTXt", b"zTXt"):
            results.append(
                ctx.clue(
                    "stego",
                    "Text stored in the image",
                    sanitize(chunk.body[:400].decode("utf-8", "replace").replace("\x00", ": ")),
                    ctx.command("exiftool {file}"),
                )
            )
    if end is not None and end < len(ctx.data):
        results.append(_trailing(ctx, end))
    results.append(_stego_tip(ctx, "zsteg {file}"))
    return results


def _trailing(ctx: FileContext, end: int) -> Finding:
    extra = len(ctx.data) - end
    return ctx.clue(
        "stego",
        f"{extra} bytes after the end of the image",
        "Viewers ignore data here, which makes it a classic hiding place.",
        ctx.command(f"dd if={{file}} bs=1 skip={end} of=trailing.bin"),
        ctx.command("binwalk {file}"),
        rule="ctf.image.trailing_data",
    )


def _stego_tip(ctx: FileContext, tool: str) -> Finding:
    return ctx.tip(
        "stego",
        "Check metadata and hidden data",
        "Try these, or use Athena's Hidden data (steg) page, which also reads hidden bits "
        "directly.",
        ctx.command("exiftool {file}"),
        ctx.command(tool),
        ctx.command("binwalk {file}"),
    )


def analyze_jpeg(ctx: FileContext) -> list[Finding]:
    results = [_stego_tip(ctx, "steghide extract -sf {file}")]
    end = ctx.data.rfind(b"\xff\xd9")
    if end != -1 and end + 2 < len(ctx.data):
        results.insert(0, _trailing(ctx, end + 2))
    start = ctx.data.find(b"\xff\xfe")
    if start != -1 and start + 4 < len(ctx.data):
        length = struct.unpack_from(">H", ctx.data, start + 2)[0]
        comment = ctx.data[start + 4 : start + 2 + length]
        if comment and all(32 <= byte < 127 or byte in (9, 10, 13) for byte in comment[:200]):
            results.insert(
                0, ctx.clue("stego", "JPEG comment", sanitize(comment[:400].decode("latin-1")))
            )
    return results


def analyze_image(ctx: FileContext) -> list[Finding]:
    return [_stego_tip(ctx, "zsteg {file}")]


def analyze_audio(ctx: FileContext) -> list[Finding]:
    return [
        ctx.tip(
            "stego",
            "Look at the audio",
            "View the spectrogram in Audacity or Sonic Visualiser, as images can be drawn in it. "
            "Also listen for Morse code, and try LSB tools on WAV files.",
            ctx.command("exiftool {file}"),
            ctx.command("sox {file} -n spectrogram -o spectrogram.png"),
        )
    ]


def analyze_video(ctx: FileContext) -> list[Finding]:
    return [
        ctx.tip(
            "stego",
            "Video file",
            "Use Athena's Hidden data (steg) page for a closer look at its structure and metadata.",
            ctx.command("ffprobe {file}"),
        )
    ]


def analyze_pdf(ctx: FileContext) -> list[Finding]:
    results = []
    for marker, title, detail in (
        (b"/JavaScript", "PDF contains JavaScript", "Read it statically. Don't open it to run it."),
        (b"/EmbeddedFile", "PDF has an embedded file", "A file may be attached inside it."),
        (b"/Encrypt", "PDF is encrypted", "Try to recover the password with pdf2john and john."),
        (b"/ObjStm", "PDF has compressed objects", "Content can be hidden inside these streams."),
    ):
        if marker in ctx.data:
            results.append(ctx.clue("forensics", title, detail))
    results.append(
        ctx.tip(
            "forensics",
            "Inspect the PDF's structure",
            "Also check for hidden layers or white text by selecting everything in a viewer.",
            ctx.command("pdfinfo {file}"),
            ctx.command("pdfid {file}"),
            ctx.command("pdf-parser {file}"),
        )
    )
    return results


def analyze_zip(ctx: FileContext) -> list[Finding]:
    """List what's inside, using only the archive's index. Nothing is decompressed."""
    try:
        with zipfile.ZipFile(io.BytesIO(ctx.data)) as archive:
            infos = archive.infolist()[:MAX_LISTED]
            comment = archive.comment
    except (zipfile.BadZipFile, ValueError, OSError, EOFError, NotImplementedError):
        return [
            ctx.clue(
                "forensics",
                "Damaged ZIP",
                "It may have been altered on purpose.",
                ctx.command("zip -FF {file} --out fixed.zip"),
            )
        ]
    names = [sanitize(info.filename) for info in infos]
    results = [
        ctx.clue(
            "forensics",
            f"Archive with {len(infos)} files",
            "\n".join(names[:MAX_SHOWN]) + ("\n..." if len(names) > MAX_SHOWN else ""),
            ctx.command("unzip -l {file}"),
        )
    ]
    if any(info.flag_bits & 1 for info in infos):
        results.append(
            ctx.clue(
                "crypto",
                "Password-protected ZIP",
                "Try a wordlist. If you know some of a file's content, also try bkcrack.",
                ctx.command("zip2john {file} > zip.hash"),
                "john --wordlist=rockyou.txt zip.hash",
                rule="ctf.archive.zip_password",
            )
        )
    if comment:
        results.append(
            ctx.clue("forensics", "ZIP comment", sanitize(comment[:400].decode("utf-8", "replace")))
        )
    lowered = [name.casefold() for name in names]
    if "androidmanifest.xml" in lowered:
        results.append(
            ctx.clue(
                "rev",
                "This is an Android app",
                "Decompile it to read the code.",
                ctx.command("jadx {file}"),
            )
        )
    elif any(name.endswith(".class") for name in lowered):
        results.append(
            ctx.clue(
                "rev",
                "This is a Java archive",
                "Decompile it to read the code.",
                ctx.command("jadx {file}"),
            )
        )
    elif "[content_types].xml" in lowered:
        results.append(
            ctx.clue(
                "forensics",
                "This is an Office document",
                "It's a ZIP inside: check for hidden sheets, macros and media.",
                ctx.command("olevba {file}"),
            )
        )
    return results


def analyze_tar(ctx: FileContext) -> list[Finding]:
    """List an uncompressed tar's headers. Nothing is extracted."""
    names = []
    try:
        with tarfile.open(fileobj=io.BytesIO(ctx.data), mode="r:") as archive:
            for member in archive:
                names.append(sanitize(member.name))
                if len(names) >= MAX_LISTED:
                    break
    except (tarfile.TarError, OSError, ValueError, EOFError):
        return [
            ctx.clue(
                "forensics",
                "Damaged tar archive",
                "It starts like a tar archive but couldn't be read to the end. It may be cut "
                "short, or have something appended or edited. Try listing it, then carving what "
                "you can.",
                ctx.command("tar -tvf {file}"),
                ctx.command("binwalk {file}"),
            )
        ]
    return [
        ctx.clue(
            "misc",
            f"Archive with {len(names)} files",
            "\n".join(names[:MAX_SHOWN]),
            ctx.command("tar -tvf {file}"),
        )
    ]


def analyze_compressed(ctx: FileContext) -> list[Finding]:
    return [
        ctx.tip(
            "misc",
            f"Compressed file ({ctx.kind})",
            "Athena doesn't extract it. Unpack it in an empty folder, then analyse that folder.",
            ctx.command("7z l {file}"),
        )
    ]


def analyze_pcap(ctx: FileContext) -> list[Finding]:
    results = []
    data = ctx.data
    if ctx.kind == "pcap" and len(data) >= 24:
        order = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        offset, packets = 24, 0
        while offset + 16 <= len(data) and packets < 2_000_000:
            length = struct.unpack_from(f"{order}I", data, offset + 8)[0]
            offset += 16 + length
            packets += 1
        results.append(
            ctx.clue(
                "forensics",
                f"Network capture with about {packets} packets",
                "Open it in Wireshark. Start with Statistics > Protocol Hierarchy, then follow "
                "TCP streams and export HTTP objects. Look for logins, file transfers and DNS.",
                ctx.command("tshark -r {file} -q -z io,phs"),
                ctx.command("tshark -r {file} -q -z conv,tcp"),
            )
        )
    for marker, title, detail in (
        (
            b"Authorization: Basic",
            "HTTP Basic credentials in the capture",
            "These are only base64-encoded.",
        ),
        (b"HTTP/1.", "Unencrypted web traffic", "Follow the streams and export any files."),
        (b"PASS ", "Possible FTP, POP3 or IRC password", "Look for USER and PASS commands."),
        (
            b"RETR ",
            "Possible file transfer over FTP",
            "The file itself is usually in another stream.",
        ),
    ):
        if marker in data:
            results.append(ctx.clue("forensics", title, detail))
    results.append(
        ctx.tip(
            "forensics",
            "Explore the capture",
            "Look at the protocols first, then follow the most interesting streams.",
            ctx.command("tshark -r {file} -q -z io,phs"),
            ctx.command("tshark -r {file} -q -z conv,tcp"),
            ctx.command("tshark -r {file} --export-objects http,exported"),
        )
    )
    return results


def analyze_sqlite(ctx: FileContext) -> list[Finding]:
    return [
        ctx.clue(
            "forensics",
            "SQLite database",
            "Look through every table. Deleted rows can also survive inside the file.",
            ctx.command("sqlite3 {file} .dump"),
        )
    ]


def analyze_memory(ctx: FileContext) -> list[Finding]:
    return [
        ctx.tip(
            "forensics",
            "May be a memory dump",
            "Identify the OS first, then look at processes, command lines and open files.",
            ctx.command("vol -f {file} windows.info"),
            ctx.command("vol -f {file} windows.pslist"),
            ctx.command("vol -f {file} windows.cmdline"),
        )
    ]


def analyze_disk(ctx: FileContext) -> list[Finding]:
    return [
        ctx.tip(
            "forensics",
            "May be a disk image",
            "List its partitions and files, including deleted ones. Autopsy can do this visually.",
            ctx.command("mmls {file}"),
            ctx.command("fls -r {file}"),
        )
    ]


def analyze_bytecode(ctx: FileContext) -> list[Finding]:
    tool = {"pyc": "pycdc {file}", "class": "cfr {file}", "wasm": "wasm2wat {file}"}.get(ctx.kind)
    return [
        ctx.clue(
            "rev",
            f"Compiled bytecode ({ctx.kind})",
            "Bytecode decompiles well, so you can usually read something close to the source.",
            *([ctx.command(tool)] if tool else []),
        )
    ]


def analyze_macho(ctx: FileContext) -> list[Finding]:
    return [
        ctx.tip("rev", "macOS executable", "Open it in Ghidra.", ctx.command("strings -n 8 {file}"))
    ]


def analyze_binary(ctx: FileContext) -> list[Finding]:
    value = entropy(ctx.data[: 1024 * 1024])
    if value > 7.5:
        return [
            ctx.clue(
                "crypto",
                f"Looks encrypted or compressed (entropy {value:.2f} of 8)",
                "The data looks random. Look for a key elsewhere, or try XOR if it's short.",
                ctx.command("binwalk -E {file}"),
                ctx.command("xxd {file}"),
                rule="ctf.file.high_entropy",
            )
        ]
    return [
        ctx.tip(
            "misc",
            "Unknown binary file",
            "Check for a damaged header: compare the first bytes with a list of file signatures.",
            ctx.command("file {file}"),
            ctx.command("xxd {file}"),
            ctx.command("strings -n 8 {file}"),
        )
    ]


# (languages, or None for any; pattern; category; title; advice)
SOURCE_PATTERNS = (
    (
        ("python",),
        r"pickle\.loads?\s*\(",
        "web",
        "Unsafe pickle",
        "Unpickling attacker data can run code.",
    ),
    (
        ("python",),
        r"yaml\.load\s*\(",
        "web",
        "Possibly unsafe YAML loading",
        "Without SafeLoader, this can run code.",
    ),
    (
        ("python",),
        r"\b(?:eval|exec)\s*\(",
        "misc",
        "eval or exec in use",
        "If input reaches it, this may be a jail or code injection.",
    ),
    (
        ("python",),
        r"render_template_string\s*\(",
        "web",
        "Possible template injection",
        "Try payloads like {{7*7}} if input reaches the template.",
    ),
    (
        ("python",),
        r"(?:random\.seed|\bMT19937\b)",
        "crypto",
        "Predictable random numbers",
        "A known seed, or enough outputs, can predict Python's random.",
    ),
    (
        ("python",),
        r"AES\.MODE_ECB",
        "crypto",
        "AES in ECB mode",
        "Identical blocks encrypt identically, which leaks patterns and allows cut-and-paste.",
    ),
    (
        ("python",),
        r"AES\.MODE_CBC",
        "crypto",
        "AES in CBC mode",
        "Check for a padding oracle, or a reused or controllable IV.",
    ),
    (
        ("python",),
        r"\b(?:getPrime|inverse|long_to_bytes)\b",
        "crypto",
        "RSA-style maths",
        "Check for a small e, shared primes, or a small or factorable n.",
    ),
    (
        ("c",),
        r"\bgets\s*\(",
        "pwn",
        "gets() in the source",
        "It has no length limit, so this is a stack overflow.",
    ),
    (
        ("c",),
        r"\bprintf\s*\(\s*[A-Za-z_]\w*\s*\)",
        "pwn",
        "Possible format string bug",
        "printf with user input as the format can leak and write memory.",
    ),
    (
        ("c",),
        r"\b(?:strcpy|strcat|sprintf)\s*\(",
        "pwn",
        "Unbounded string copy",
        "Check whether the destination can overflow.",
    ),
    (
        ("php",),
        r"\bunserialize\s*\(",
        "web",
        "PHP unserialize",
        "Attacker data here can allow object injection.",
    ),
    (
        ("php",),
        r"(?:include|require)(?:_once)?\s*\(?\s*\$_",
        "web",
        "File inclusion from user input",
        "Try php://filter to read source, and path traversal.",
    ),
    (
        ("php",),
        r"[^=!]==[^=].*(?:md5|sha1|\$_)",
        "web",
        "Loose comparison",
        "Try type juggling, such as magic hashes starting 0e.",
    ),
    (
        ("php",),
        r"\b(?:system|exec|shell_exec|passthru)\s*\(",
        "web",
        "Shell command from PHP",
        "Check whether input reaches it.",
    ),
    (
        ("javascript",),
        r"\beval\s*\(|new Function\s*\(",
        "web",
        "eval in JavaScript",
        "Check whether input reaches it.",
    ),
    (
        ("javascript",),
        r"__proto__|\bmerge\s*\(",
        "web",
        "Possible prototype pollution",
        "Check for a recursive merge of user-controlled objects.",
    ),
    (
        ("html", "javascript"),
        r"innerHTML\s*=",
        "web",
        "Writes to innerHTML",
        "If input reaches it, this may be XSS.",
    ),
    (
        ("solidity",),
        r"\.call\{?.*value|tx\.origin",
        "crypto",
        "Risky Solidity pattern",
        "Check for reentrancy or tx.origin authentication.",
    ),
    (
        None,
        r"(?i)\b(?:select|insert|update|delete)\b.{0,60}(?:\+|%s|\{|\$_)",
        "web",
        "SQL built from strings",
        "This may allow SQL injection.",
    ),
)
COMMON_WORDS = frozenset(
    "the and of to in is it you that was for on are with as his they be at this have from or "
    "one had by but not what all were we when your can said there use an each which she do how "
    "their if will up about out many then them these so some her would make like him into".split()
)
RSA_VALUES = re.compile(r"(?im)^\s*(n|e|c|p|q)\s*[=:]\s*(?:0x[0-9a-f]+|\d+)\s*$")
REMOTE_SERVICE = re.compile(r"\bnc\s+[\w.-]+\s+\d{2,5}\b")
HEX_OR_BASE64 = re.compile(r"[A-Za-z0-9+/=]{40,}")


def analyze_text(ctx: FileContext) -> list[Finding]:
    text = ctx.data[: 1024 * 1024].decode("utf-8", "replace")
    results = []
    for languages, pattern, category, title, advice in SOURCE_PATTERNS:
        if languages is not None and ctx.language not in languages:
            continue
        if languages is None and ctx.language is None:
            continue
        match = re.search(pattern, text)
        if match:
            line = text.count("\n", 0, match.start()) + 1
            results.append(ctx.clue(category, title, f"Line {line}. {advice}"))
    values = {match.lower() for match in RSA_VALUES.findall(text)}
    if {"n", "e"} <= values or {"n", "c"} <= values:
        results.append(
            ctx.clue(
                "crypto",
                "Looks like RSA values",
                "Check whether n is factorable on factordb. Small e with no padding may allow "
                "taking a direct root. Shared factors between keys also break RSA.",
            )
        )
    if "-----BEGIN" in text and "PRIVATE KEY" in text:
        results.append(
            ctx.clue(
                "crypto",
                "Contains a private key",
                "Inspect it, and see what it decrypts or logs in to.",
                ctx.command("openssl pkey -in {file} -text -noout"),
            )
        )
    if match := REMOTE_SERVICE.search(text):
        results.append(ctx.clue("pwn", "Remote service mentioned", sanitize(match.group())))
    if ctx.language is None:
        results += _ciphertext_clues(ctx, text)
    return results


def _looks_like_english(text: str) -> bool:
    words = re.findall(r"[a-z']+", text.casefold())
    if not words:
        return False
    common = sum(word in COMMON_WORDS for word in words)
    return common / len(words) > 0.15


def _ciphertext_clues(ctx: FileContext, text: str) -> list[Finding]:
    results = []
    if HEX_OR_BASE64.search(text):
        results.append(
            ctx.tip(
                "crypto",
                "Contains a long encoded-looking string",
                "Try CyberChef's Magic operation, or Athena's Decode tool.",
            )
        )
        # Encoded text has letter frequencies too, which would give a misleading cipher guess.
        return results
    if FLAG_SHAPE.search(text):
        return results  # It already reads as a flag, so it isn't ciphertext.
    visible = [char for char in text if not char.isspace()]
    if not visible or sum(char.isalpha() for char in visible) / len(visible) < 0.6:
        return results  # Mostly numbers or symbols: frequency analysis says nothing.
    value = index_of_coincidence(text)
    # Plain English has language-like letter frequencies too, but also contains common words.
    if value is not None and len(text.split()) < 200 and not _looks_like_english(text):
        if value > 0.052:
            detail = (
                "Letter frequencies look like a language, which suggests Caesar or substitution."
            )
            results.append(ctx.tip("crypto", "May be a simple cipher", detail))
        elif value < 0.046:
            detail = "Letter frequencies are flat, which suggests Vigenere or a modern cipher."
            results.append(ctx.tip("crypto", "May be a polyalphabetic cipher", detail))
    return results


ANALYZERS: dict[str, Callable[[FileContext], list[Finding]]] = {
    "elf": analyze_elf,
    "pe": analyze_pe,
    "macho": analyze_macho,
    "png": analyze_png,
    "jpeg": analyze_jpeg,
    "gif": analyze_image,
    "bmp": analyze_image,
    "wav": analyze_audio,
    "mp3": analyze_audio,
    "audio": analyze_audio,
    "video": analyze_video,
    "pdf": analyze_pdf,
    "zip": analyze_zip,
    "tar": analyze_tar,
    "gzip": analyze_compressed,
    "bzip2": analyze_compressed,
    "xz": analyze_compressed,
    "7z": analyze_compressed,
    "rar": analyze_compressed,
    "pcap": analyze_pcap,
    "pcapng": analyze_pcap,
    "sqlite": analyze_sqlite,
    "memory": analyze_memory,
    "disk": analyze_disk,
    "pyc": analyze_bytecode,
    "class": analyze_bytecode,
    "wasm": analyze_bytecode,
    "binary": analyze_binary,
    "text": analyze_text,
}
