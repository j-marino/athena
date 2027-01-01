"""Does Athena install from its wheels, and work, on a clean Linux of each kind?

It builds the wheels. Then, in a new container of each distro, as an ordinary user, it installs the
core with uv, which brings its own Python, and runs a few commands, then the same with every part.
Nothing is left on this machine but the distros' images. Needs podman or docker, and the internet.

    uv run python scripts/clean_installs.py [DISTRO...]
"""

import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {
    "debian": "docker.io/library/debian:stable-slim",
    "ubuntu": "docker.io/library/ubuntu:latest",
    "arch": "docker.io/library/archlinux:latest",
    "alpine": "docker.io/library/alpine:latest",
}
# QR codes are read with zxing-cpp, which has no ready-built wheel for Alpine's C library.
LEFT_OUT = {"alpine": "screen"}
STEPS = """
set -e
mkdir -p $HOME
export PATH=/given/uv/bin:$HOME/.local/bin:$PATH ATHENA_NO_STATS=1
uv tool install --quiet --python 3.13 /given/athena-*.whl
athena agent find is my disk full
athena parts --format agent
athena explain ssh-basics --format agent > /dev/null
athena doctor --format agent
echo "--- with every part${LEFT_OUT:+ but $LEFT_OUT, which needs a compiler here}"
parts=$(ls /given/athena_*.whl | grep -v "athena_${LEFT_OUT:-none}-" | sed "s/^/--with /")
uv tool install --quiet --force --python 3.13 /given/athena-*.whl $parts
athena parts
athena overview --format agent --detail brief
athena decode auto aGVsbG8gd29ybGQ= --format agent
"""


def _run(argv: list[str], **options) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, check=False, **options)


def check(engine: str, name: str, given: Path) -> tuple[str, bool, str]:
    mount = f"{given}:/given:ro,z"
    person = (
        "--user",
        "1000:1000",
        "-e",
        "HOME=/tmp/home",
        "-e",
        f"LEFT_OUT={LEFT_OUT.get(name, '')}",
    )
    options = ("--rm", "--pull=missing", *person, "-v", mount)
    argv = [engine, "run", *options, IMAGES[name], "sh", "-c", STEPS]
    done = _run(argv, timeout=600)
    return name, done.returncode == 0, (done.stdout + done.stderr).strip()


def main() -> int:
    engine = shutil.which("podman") or shutil.which("docker")
    if not engine:
        print("This needs podman or docker.", file=sys.stderr)
        return 2
    chosen = sys.argv[1:] or list(IMAGES)
    with tempfile.TemporaryDirectory(prefix="athena-wheels-") as folder:
        given = Path(folder)
        given.chmod(0o755)  # So the container's user can read it.
        built = _run(["uv", "build", "--all-packages", "--wheel", "--out-dir", folder], cwd=ROOT)
        # The uv that runs anywhere, since a distro's C library may not suit this machine's.
        target = ("--python-platform", "x86_64-unknown-linux-musl", "--target", str(given / "uv"))
        got = _run(["uv", "pip", "install", "--quiet", *target, "uv"])
        if built.returncode or got.returncode:
            print(built.stderr + got.stderr, file=sys.stderr)
            return 1
        with ThreadPoolExecutor() as pool:
            results = list(pool.map(lambda name: check(engine, name, given), chosen))
    for name, worked, said in results:
        print(f"=== {name}: {'works' if worked else 'FAILED'}\n{said}\n")
    return int(not all(worked for _name, worked, _said in results))


if __name__ == "__main__":
    raise SystemExit(main())
