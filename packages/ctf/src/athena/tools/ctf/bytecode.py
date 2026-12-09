"""A look inside compiled Python (.pyc): its constants, names and instructions.

Loading bytecode with marshal isn't safe on hostile data, so it happens in the sandbox, with the
system's Python. The code is only disassembled, never run.
"""

import shutil
from collections.abc import Iterator
from pathlib import Path

from athena.core import sandbox
from athena.core.findings import Finding
from athena.core.sanitize import sanitize
from athena.domains.ctf.flags import find_flags

SCRIPT = r"""
import dis, importlib.util, marshal, sys, types
data = open(sys.argv[1], "rb").read()
if data[:4] != importlib.util.MAGIC_NUMBER:
    print("VERSION MISMATCH"); sys.exit(0)
code = marshal.loads(data[16:])
def walk(c, depth=0):
    yield c
    for k in c.co_consts:
        if isinstance(k, types.CodeType) and depth < 6:
            yield from walk(k, depth + 1)
print("== constants")
for c in walk(code):
    for k in c.co_consts:
        if isinstance(k, (str, bytes, int)) and not isinstance(k, bool) and k not in (None, 0, 1):
            print(f"{c.co_name}: {k!r}"[:300])
print("== names")
names = sorted({n for c in walk(code) for n in c.co_names})
print(" ".join(names)[:2000])
print("== instructions")
for c in walk(code):
    print(f"--- {c.co_name}")
    for ins in list(dis.get_instructions(c))[:200]:
        print(f"{ins.opname} {ins.argrepr}"[:160])
"""


def analyse(path: Path, relative: str, prefix: str) -> Iterator[Finding]:
    if not path.is_file() or shutil.which("python3") is None or not sandbox.available():
        return
    inside = sandbox.inside_path(path)
    result = sandbox.run(
        f"python3 -I /context/look.py {inside}",
        path,
        timeout=30,
        extra={"look.py": SCRIPT.encode()},
    )
    output = sanitize(result.output)
    if "VERSION MISMATCH" in output:
        yield Finding(
            relative,
            "tip",
            "rev",
            "Compiled for a different Python version",
            "Athena reads bytecode with this system's Python, which doesn't match. Its first four "
            "bytes say which version made it. Decompile it with pycdc, or use that Python's dis.",
            (f"xxd {path.name} | head -1",),
        )
        return
    if "== constants" not in output:
        return
    constants = output.split("== constants", 1)[1].split("== names", 1)[0].strip()
    names = output.split("== names", 1)[1].split("== instructions", 1)[0].strip()
    for hit in find_flags(output.encode(), prefix, try_xor=False):
        yield Finding(
            relative,
            "flag",
            "rev",
            sanitize(hit.value),
            f"Found in the compiled code's constants, as {hit.how}.",
        )
    yield Finding(
        relative,
        "clue",
        "rev",
        "Strings and numbers inside the compiled Python",
        f"{constants[:2500]}\n\nNames it uses: {names[:600]}\nA check usually compares your "
        "input with one of these after changing it. The instructions are in Athena's output, or "
        "decompile it with pycdc for something close to the source.",
        (
            'python3 -c "import dis, marshal; dis.dis(marshal.loads('
            f"open('{path.name}', 'rb').read()[16:]))\"",
        ),
    )
