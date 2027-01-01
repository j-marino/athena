"""What's installed is what's here: a part's wheel holds every file the part has."""

import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
# Where uv keeps the build tool. Each test's own cache folder is empty, so it's read first.
CACHE = os.environ.get("UV_CACHE_DIR") or str(
    Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "uv"
)


@pytest.mark.skipif(shutil.which("uv") is None, reason="needs uv")
@pytest.mark.parametrize("part", sorted(p.parent.name for p in ROOT.glob("packages/*/src")))
def test_a_wheel_leaves_nothing_out(part, tmp_path):
    source = ROOT / "packages" / part
    done = subprocess.run(
        ["uv", "build", "--offline", "--wheel", str(source), "-o", str(tmp_path)],
        capture_output=True,
        text=True,
        env={**os.environ, "UV_CACHE_DIR": CACHE},
    )
    if "network was disabled" in done.stderr:
        pytest.skip("the build tool isn't downloaded yet")
    assert done.returncode == 0, done.stderr
    [wheel] = tmp_path.glob("*.whl")
    with zipfile.ZipFile(wheel) as opened:
        built = set(opened.namelist())
    wanted = {p.relative_to(source / "src").as_posix() for p in source.glob("src/**/*.py")}
    assert wanted <= built
