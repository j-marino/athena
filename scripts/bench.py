"""Rough timings for the parts of Athena where speed matters. Run it before and after a change.

The test data is made fresh with a fixed seed, so runs compare fairly on one machine. Timings
aren't compared between machines, so this isn't a test.
"""

import random
import subprocess
import sys
import time

from athena.domains.ctf.flags import find_flags

SIZE_MIB = 4
REPEATS = 4


def timed(label: str, work) -> None:
    start = time.perf_counter()
    work()
    print(f"{label:<32} {(time.perf_counter() - start) * 1000:10.1f} ms")


def process(label: str, *command: str) -> None:
    # check=True, so a command failing straight away can't pass for one that's fast.
    best = []
    for _ in range(REPEATS):
        start = time.perf_counter()
        subprocess.run(command, capture_output=True, check=True)
        best.append(time.perf_counter() - start)
    print(f"{label:<32} {min(best) * 1000:10.1f} ms")


def main() -> None:
    source = random.Random(1)
    data = bytearray(source.randbytes(SIZE_MIB * 1024 * 1024))
    for number in range(200):
        at = source.randrange(len(data) - 64)
        data[at : at + 20] = f"flag{{bench_{number:06d}}}".encode()
    data = bytes(data)
    timed(f"find_flags on {SIZE_MIB} MiB", lambda: find_flags(data))
    process("python -c pass", sys.executable, "-c", "pass")
    process("import athena.cli", sys.executable, "-c", "import athena.cli")
    # app() has to be called: `python -m athena.cli` only imports it, and never runs the command.
    run = "import sys; sys.argv = ['athena', *sys.argv[1:]]; from athena.cli import app; app()"
    process("athena parts", sys.executable, "-c", run, "parts")
    process("athena decode auto", sys.executable, "-c", run, "decode", "auto", "aGk=")


if __name__ == "__main__":
    main()
