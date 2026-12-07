"""Help with the most common reversing challenge: input transformed byte by byte, then compared
with a table in the binary. Athena finds the table and the constants near the check, and tries
the usual transforms in reverse. The binary is disassembled in the sandbox, never run.
"""

import re
import shutil
import struct
from collections.abc import Iterator
from itertools import permutations
from pathlib import Path

from athena.core import sandbox
from athena.core.findings import Finding
from athena.core.flags import KNOWN_PREFIXES
from athena.core.sanitize import sanitize

MAX_TABLE = 128
MAX_KEY = 4
MAX_CONSTANTS = 8
_TABLE_COMPARE = re.compile(r"cmp\s+\w+,\s*BYTE PTR \[\w+\+0x([0-9a-f]+)\]")
_IMMEDIATE = re.compile(r"(?:mov|xor|add|sub)\s+\w+,\s*0x([0-9a-f]+)$")
_LENGTH = re.compile(r"cmp\s+[re]?[a-d]x,\s*0x([0-9a-f]+)$")


def sections(data: bytes) -> list[tuple[str, int, int, int]]:
    """(name, address, file offset, size) for each section of an ELF file."""
    if data[:4] != b"\x7fELF" or len(data) < 64:
        return []
    is64, little = data[4] == 2, data[5] == 1
    order = "<" if little else ">"
    try:
        if is64:
            (shoff,) = struct.unpack_from(order + "Q", data, 0x28)
            shentsize, shnum, shstrndx = struct.unpack_from(order + "HHH", data, 0x3A)
        else:
            (shoff,) = struct.unpack_from(order + "I", data, 0x20)
            shentsize, shnum, shstrndx = struct.unpack_from(order + "HHH", data, 0x2E)
        headers = []
        for index in range(min(shnum, 200)):
            base = shoff + index * shentsize
            if is64:
                name, _type, _flags, addr, offset, size = struct.unpack_from(
                    order + "IIQQQQ", data, base
                )
            else:
                name, _type, _flags, addr, offset, size = struct.unpack_from(
                    order + "IIIIII", data, base
                )
            headers.append((name, addr, offset, size))
        _, _, names_offset, names_size = headers[shstrndx]
        names = data[names_offset : names_offset + names_size]
    except (struct.error, IndexError):
        return []
    found = []
    for name, addr, offset, size in headers:
        end = names.find(b"\x00", name)
        found.append((names[name:end].decode("ascii", "replace"), addr, offset, size))
    return found


def read_at(data: bytes, address: int, length: int) -> bytes:
    for name, start, offset, size in sections(data):
        if start and start <= address < start + size and name != ".bss":
            begin = offset + (address - start)
            return data[begin : begin + min(length, start + size - address)]
    return b""


def analyse(path: Path, relative: str, data: bytes, prefix: str) -> Iterator[Finding]:
    if not path.is_file() or shutil.which("objdump") is None or not sandbox.available():
        return
    result = sandbox.run(
        f"objdump -d -M intel --no-show-raw-insn {sandbox.inside_path(path)}", path, timeout=60
    )
    if result.exit_code != 0:
        return
    lines = [line.strip() for line in result.output.splitlines()]
    compares = [
        (i, int(m[1], 16)) for i, line in enumerate(lines) if (m := _TABLE_COMPARE.search(line))
    ]
    if not compares:
        return
    length, check_line = _length(lines)
    first = compares[0][0]
    # The constants that matter sit between the length check and the end of the compare loop.
    start = check_line if 0 <= first - check_line <= 80 else max(0, first - 30)
    window = lines[start : compares[-1][0] + 20]
    constants = _constants(window, length)
    address = compares[0][1]
    table = read_at(data, address, length or MAX_TABLE)
    if not table:
        return
    if not length:
        table = table.split(b"\x00\x00", 1)[0] or table
    solved = solve(table, constants, prefix)
    shown = " ".join(f"{byte:02x}" for byte in table[:48]) + (" ..." if len(table) > 48 else "")
    facts = (
        f"Your input is compared with {len(table)} bytes at 0x{address:x}: {shown}\n"
        f"Constants used near the check: {', '.join(f'0x{c:02x}' for c in constants) or 'none'}"
    )
    if solved:
        flag, how, script = solved
        yield Finding(
            relative,
            "flag",
            "rev",
            sanitize(flag),
            f"How: {how}\n{facts}\n\nUndoing it in Python:\n{script}\n"
            "Check it by running the program in a VM, or by reading the loop in Ghidra.",
        )
        return
    yield Finding(
        relative,
        "clue",
        "rev",
        "The comparison table, ready to reverse",
        f"{facts}\nAthena tried XOR with each constant, a repeating XOR key, and adding or "
        "subtracting a multiple of the position, but none gave a flag. Read the loop to see the "
        "exact operation, then undo it in this script:\n" + _template(table, constants),
    )


def _length(lines: list[str]) -> tuple[int, int]:
    """The required input length, from the cmp after strlen, and that line's position."""
    for index, line in enumerate(lines):
        if "call" in line and "<strlen@plt>" in line:
            for offset, after in enumerate(lines[index + 1 : index + 6], index + 1):
                match = _LENGTH.search(after)
                if match:
                    value = int(match[1], 16)
                    if 0 < value <= MAX_TABLE:
                        return value, offset
    return 0, -1


def _constants(window: list[str], length: int) -> list[int]:
    found: list[int] = []
    for line in window:
        if re.search(r"\b[re]?(sp|bp|ip)\b", line):
            continue  # Stack and instruction-pointer arithmetic, not data.
        match = _IMMEDIATE.search(line)
        if match:
            value = int(match[1], 16) & 0xFF
            if value and value != length and value not in found:
                found.append(value)
    return found[:MAX_CONSTANTS]


def _wanted(prefix: str) -> re.Pattern[bytes]:
    names = [
        re.escape(name) for name in (*KNOWN_PREFIXES, prefix.strip().removesuffix("{")) if name
    ]
    return re.compile(rb"(?i)^(?:" + "|".join(names).encode() + rb")\{[\x21-\x7e]{2,120}\}$")


def solve(table: bytes, constants: list[int], prefix: str = "") -> tuple[str, str, str] | None:
    """Try the usual transforms in reverse. Returns (flag, explanation, script) if one fits."""
    wanted = _wanted(prefix)
    steps = sorted({c for c in constants if c < 64} | set(range(1, 17)))
    candidates: list[tuple[tuple[int, ...], int, str]] = []
    for size in range(1, MAX_KEY + 1):
        for key in permutations(constants, size) if size > 1 else ((c,) for c in range(1, 256)):
            for step in [0, *steps]:
                candidates.append((key, step, "xor-then-add"))
                if step:
                    candidates.append((key, step, "add-then-xor"))
    head = table[:3]
    for key, step, order in candidates:
        # A flag starts with letters, so test three bytes before decoding the whole table.
        if not _letters(head, key, step, order):
            continue
        if order == "xor-then-add":
            plain = bytes(((t - step * i) & 0xFF) ^ key[i % len(key)] for i, t in enumerate(table))
        else:
            plain = bytes(
                (((t ^ key[i % len(key)]) - step * i) & 0xFF) for i, t in enumerate(table)
            )
        if wanted.match(plain):
            return (
                plain.decode("ascii"),
                _explain(key, step, order),
                _script(table, key, step, order),
            )
    return None


def _letters(head: bytes, key: tuple[int, ...], step: int, order: str) -> bool:
    for i, t in enumerate(head):
        if order == "xor-then-add":
            value = ((t - step * i) & 0xFF) ^ key[i % len(key)]
        else:
            value = ((t ^ key[i % len(key)]) - step * i) & 0xFF
        if not (65 <= value <= 90 or 97 <= value <= 122):
            return False
    return True


def _explain(key: tuple[int, ...], step: int, order: str) -> str:
    shown = ", ".join(f"0x{k:02x}" for k in key)
    xor = (
        f"XORed with 0x{key[0]:02x}" if len(key) == 1 else f"XORed with the repeating key [{shown}]"
    )
    if not step:
        return f"each input byte is {xor}, and must equal the table."
    if order == "xor-then-add":
        return (
            f"each input byte is {xor}, then has {step} times its position added (wrapping at "
            "256), and must equal the table. So input = (table - "
            f"{step}*i) XOR key, keeping each value in 0 to 255."
        )
    return (
        f"each input byte has {step} times its position added, then is {xor}, and must equal "
        f"the table. So input = (table XOR key) - {step}*i, keeping each value in 0 to 255."
    )


def _script(table: bytes, key: tuple[int, ...], step: int, order: str) -> str:
    keys = ", ".join(f"0x{k:02x}" for k in key)
    formula = (
        f"((t - {step} * i) & 0xff) ^ key[i % len(key)]"
        if order == "xor-then-add"
        else f"((t ^ key[i % len(key)]) - {step} * i) & 0xff"
    )
    return (
        f"  table = bytes.fromhex('{table.hex()}')\n"
        f"  key = [{keys}]\n"
        f"  print(bytes({formula} for i, t in enumerate(table)))"
    )


def _template(table: bytes, constants: list[int]) -> str:
    return (
        f"  table = bytes.fromhex('{table.hex()}')\n"
        f"  constants = [{', '.join(f'0x{c:02x}' for c in constants)}]\n"
        "  # Replace this with the opposite of what the loop does to each byte:\n"
        "  print(bytes((t ^ constants[0]) & 0xff for i, t in enumerate(table)))"
    )
