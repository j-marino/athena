"""How much shorter Athena's answers are than what an agent would have run, on this machine.

For each command in `src/athena/data/commands.json` that's safe to run and has a baseline, this runs
the baseline, a careful version of it where one is written, and Athena in both its formats. It reads
this machine, changes nothing, and contacts nothing. Printed text is cut at 30,000 bytes, as an
agent's own shell tool cuts it, so a huge log counts for no more than an agent would have read.

These are sizes only. They don't say that the answers are as good: run_bench.py checks that for made
up machines. They're also not the figures in `athena agent stats`, which count your real runs. Don't
add the two together.

    uv run python scripts/agent_bench/savings.py [--json]
"""

import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from athena.core import catalogue
from athena.core.agent_output import BYTES_PER_TOKEN
from athena.safety.probe import SHOWN_BYTES

TIMEOUT = 25
AT_ONCE = 4
WORDS = {
    "ask": "disk full",
    "cmd explain": "tar -xzf",
    "lib query": "wifi",
    "lib preflight": "wifi",
}
ENV = {**os.environ, "ATHENA_NO_STATS": "1", "MANPAGER": "cat", "LC_ALL": "C.UTF-8"}


def _sample(folder: Path) -> Path:
    """A file with a flag in it, and plenty that isn't."""
    path = folder / "sample.bin"
    noise = b"".join(b"GCC: build %06d at 10.0.0.%d\0\x01\x02" % (n, n % 250) for n in range(4000))
    path.write_bytes(b"\x7fELF" + noise + b"flag{found_it}\0")
    return path


def _size(argv: list[str]) -> int | None:
    """Bytes an agent would read, errors too. None if it took too long."""
    pipes = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "stdin": subprocess.DEVNULL}
    with subprocess.Popen(argv, env=ENV, start_new_session=True, **pipes) as running:
        try:
            printed, _none = running.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            os.killpg(running.pid, signal.SIGKILL)  # What the shell started too.
            return None
    return min(len(printed), SHOWN_BYTES)


def measure(name: str, entry: dict, sample: Path) -> dict:
    words = WORDS.get(name, "")
    shell = entry["baseline"].replace("{path}", str(sample)).replace("{words}", words.split(" ")[0])
    given = [str(sample)] if "{path}" in entry["baseline"] else words.split()
    athena = [shutil.which("athena") or "athena", *name.split()]
    if name == "cmd explain":
        given = [words]
    row = {"command": name, "baseline": _size(["sh", "-c", shell])}
    row["careful"] = _size(["sh", "-c", entry["careful"]]) if "careful" in entry else None
    row["json"] = _size([*athena, *given, "--json"])
    row["agent"] = _size([*athena, *given, "--format", "agent"])
    return row


def run() -> list[dict]:
    """Every pair this can measure. Ones that need an address, an ID or a picture are left out."""
    entries = json.loads(catalogue.FILE.read_text(encoding="utf-8"))
    chosen = {
        name: entry
        for name, entry in entries.items()
        if entry["access"] == "read"
        and "baseline" in entry
        and not any(hole in entry["baseline"] for hole in ("{id}", "{url}", "{range}", "{list}"))
        and name.split()[0] not in ("screen", "steg", "osint")
        and name != "recon usb image"
    }
    with tempfile.TemporaryDirectory(prefix="athena-savings-") as folder:
        sample = _sample(Path(folder))
        with ThreadPoolExecutor(AT_ONCE) as pool:
            return list(pool.map(lambda item: measure(*item, sample), chosen.items()))


def main() -> int:
    rows = run()
    if "--json" in sys.argv[1:]:
        print(json.dumps(rows, indent=1))
        return 0
    print(f"{'command':24}{'baseline':>10}{'careful':>10}{'JSON':>10}{'agent':>8}  agent/baseline")
    for row in rows:
        cells = [row[key] for key in ("baseline", "careful", "json", "agent")]
        shown = "".join(
            f"{'-' if cell is None else cell:>{width}}"
            for cell, width in zip(cells, (10, 10, 10, 8), strict=True)
        )
        both = row["agent"] and row["baseline"]
        share = f"  {row['agent'] / row['baseline']:.2f}" if both else ""
        print(f"{row['command']:24}{shown}{share}")
    for key, title in (("baseline", "the obvious command"), ("careful", "a careful one")):
        pairs = [(row[key], row["agent"]) for row in rows if row[key] and row["agent"]]
        before, after = (sum(side) for side in zip(*pairs, strict=True))
        longer = sum(new > old for old, new in pairs)
        few, many = (round((before - after) / size) for size in BYTES_PER_TOKEN)
        middle = statistics.median(new / old for old, new in pairs)
        print(
            f"\nAgainst {title}, {len(pairs)} commands: {before} bytes, now {after}. About "
            f"{few} to {many} tokens fewer. Median size {middle:.0%}. Athena's is longer in "
            f"{longer}."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
