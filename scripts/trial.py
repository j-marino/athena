"""How many challenges Athena solves on its own, and how long it takes.

    uv run python scripts/trial.py [FOLDER] [--min N]

FOLDER holds one folder per challenge and a challenges.json with each flag (default:
tests/challenges). A challenge counts as solved when Athena reports its flag, and Athena must also
give a 'Next steps' guide that shows how. Nothing is sent over the network.
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from athena.core import recipe_scan
from athena.tools.ctf.scan import analyze_path

DEFAULT = Path(__file__).resolve().parent.parent / "tests" / "challenges"


def prepare(source: Path, work: Path) -> Path:
    """A copy of the challenges, with git bundles cloned into folders."""
    target = work / source.name
    shutil.copytree(source, target)
    for bundle in target.rglob("*.bundle"):
        subprocess.run(
            ["git", "clone", "-q", str(bundle), str(bundle.with_suffix(""))],
            check=True,
            capture_output=True,
        )
        bundle.unlink()
    return target


def run(folder: Path) -> list[dict]:
    spec = json.loads((folder / "challenges.json").read_text())
    prefix = spec.get("flag_prefix", "")
    results = []
    with tempfile.TemporaryDirectory() as work:
        root = prepare(folder, Path(work))
        for name, expected in spec["challenges"].items():
            missing = [tool for tool in expected.get("needs", []) if shutil.which(tool) is None]
            if missing:
                results.append({"name": name, "result": "skipped", "why": ", ".join(missing)})
                continue
            start = time.monotonic()
            found = recipe_scan.collect("ctf", str(root / name), prefix, analyze_path)
            seconds = time.monotonic() - start
            flags = {f.title for f in found if f.kind == "flag"}
            guide = next((f for f in found if f.title == "Next steps"), None)
            if expected["flag"] in flags:
                result = "solved" if guide and expected["flag"] in guide.detail else "no guide"
            else:
                result = "missed"
            results.append({"name": name, "result": result, "seconds": round(seconds, 1)})
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folder", nargs="?", type=Path, default=DEFAULT)
    parser.add_argument("--min", type=int, default=0, help="Fail unless at least this many solve.")
    options = parser.parse_args()
    results = run(options.folder)
    for item in results:
        extra = f"{item['seconds']}s" if "seconds" in item else f"needs {item['why']}"
        print(f"{item['result']:9} {item['name']:28} {extra}")
    solved = sum(item["result"] == "solved" for item in results)
    print(f"\n{solved} of {len(results)} solved, with the way shown.")
    return 0 if solved >= options.min else 1


if __name__ == "__main__":
    sys.exit(main())
