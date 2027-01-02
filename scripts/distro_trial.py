"""Run `athena packages` and `athena overview` in real Linux distributions, as an ordinary user.

Each container gets the source read-only, installs Python 3.13 with uv, then runs both commands as
uid 1000 (Athena refuses root). Nothing on the host changes. Containers are removed by podman when
they finish. Images are only pulled, never removed: remove any you added yourself afterwards.

    uv run python scripts/distro_trial.py                    # every target, as downloaded
    uv run python scripts/distro_trial.py --refresh alpine   # the package lists refreshed first
    uv run python scripts/distro_trial.py --record tests/domains/fixtures/distros --refresh

--refresh runs each package manager's own refresh inside the throwaway container only, so the
answers use real data. --record keeps each packages snapshot, trimmed, as a test fixture.
A run passes when each command exits 0, 2 or 5, prints valid JSON and leaves no traceback.
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UV = shutil.which("uv") or "/usr/local/bin/uv"
TARGETS = {
    "arch": "docker.io/library/archlinux:latest",
    "tumbleweed": "registry.opensuse.org/opensuse/tumbleweed:latest",
    "leap16": "registry.opensuse.org/opensuse/leap:16.0",
    "alpine": "docker.io/library/alpine:latest",
    "debian": "docker.io/library/debian:stable-slim",
    "alma9": "docker.io/library/almalinux:9",
    "alma8": "docker.io/library/almalinux:8",
}
# Alpine is musl, so the host's glibc uv can't run there; it takes uv from its own repository.
UV_SETUP = {"alpine": "apk add --no-cache uv >/dev/null 2>&1"}
# Each package manager's own refresh, run only inside the throwaway container.
REFRESH = {
    "arch": "pacman -Sy --noconfirm",
    "tumbleweed": "zypper -n --gpg-auto-import-keys ref",
    "leap16": "zypper -n --gpg-auto-import-keys ref",
    "alpine": "apk update",
    "debian": "apt-get update",
    "alma9": "dnf -q makecache",
    "alma8": "dnf -q makecache",
}
# Trimmed snapshots keep this many lines of each command's output: enough for its header and rows.
FIXTURE_LINES = 40
COMMANDS = {"packages": ("packages", "--json"), "overview": ("overview", "--json")}
EXIT_OK = {0, 2, 5}
_SCRIPT = """\
set -u
{refresh}
{uv_setup}
export UV_PYTHON_INSTALL_DIR=/opt/pyroot UV_CACHE_DIR=/tmp/uvcache
{uv} python install 3.13 >/tmp/pi.log 2>&1 || {{ echo SETUP_FAILED; tail -5 /tmp/pi.log; exit 3; }}
{uv} venv -q -p 3.13 /opt/deps || {{ echo SETUP_FAILED; exit 3; }}
{uv} pip install -q -p /opt/deps/bin/python "typer>=0.28,<0.29" "rich>=13" "textual>=1.0" \
  || {{ echo SETUP_FAILED; exit 3; }}
cd /tmp
/opt/deps/bin/python -I /opt/drop.py /opt/deps/bin/python -c "import os; print('USER', os.getuid())"
chmod 777 /out && : >/out/snapshot.json && chmod 666 /out/snapshot.json
for name in packages overview; do
  case $name in
    packages) args="packages --json --save-snapshot /out/snapshot.json" ;;
    overview) args="overview --json" ;;
  esac
  env -i HOME=/tmp PATH=/usr/local/bin:/usr/bin:/bin:/sbin:/usr/sbin \\
    PYTHONPATH=/opt/athena/src:/opt/athena/linux/src PYTHONDONTWRITEBYTECODE=1 \\
    /opt/deps/bin/python -I /opt/drop.py /opt/deps/bin/python -c \\
    "import sys; sys.argv=['athena']+sys.argv[1:]; from athena.fast_cli import main; main()" \\
    $args >/out/$name.json 2>/out/$name.err
  echo "RESULT $name $?"
done
"""


def _mounts(work: Path) -> list[str]:
    volumes = [
        f"{ROOT / 'src'}:/opt/athena/src:ro",
        f"{ROOT / 'packages' / 'linux' / 'src'}:/opt/athena/linux/src:ro",
        f"{work}:/out",
        f"{work / 'drop.py'}:/opt/drop.py:ro",
        f"{UV}:/usr/local/bin/uv:ro",
    ]
    return [item for volume in volumes for item in ("-v", volume)]


def run_target(name: str, image: str, refresh: bool = False) -> dict:
    """Run both commands in one fresh container, and say what each printed and exited with."""
    work = Path(tempfile.mkdtemp(prefix="athena-trial-"))
    try:
        (work / "drop.py").write_text(
            "import os, sys\n"
            "os.setgroups([]); os.setgid(1000); os.setuid(1000)\n"
            "os.execv(sys.argv[1], sys.argv[1:])\n"
        )
        uv = "uv" if name in UV_SETUP else "/usr/local/bin/uv"
        refreshing = f"{REFRESH[name]} >/dev/null 2>&1; echo REFRESH $?" if refresh else ""
        script = _SCRIPT.format(refresh=refreshing, uv_setup=UV_SETUP.get(name, ""), uv=uv)
        # Not :Z on the mounts, which would relabel the source and uv on this machine.
        unlabelled = ("--security-opt", "label=disable")
        command = ["podman", "run", "--rm", *unlabelled, *_mounts(work), image, "sh", "-c", script]
        done = subprocess.run(command, capture_output=True, text=True, timeout=1200, check=False)
        lines = done.stdout.splitlines()
        codes = {line.split()[1]: line.split()[2] for line in lines if line.startswith("RESULT ")}
        return {
            "podman_rc": done.returncode,
            "setup_failed": any(line.startswith("SETUP_FAILED") for line in lines),
            "refresh": next((line.split()[1] for line in lines if line.startswith("REFRESH ")), ""),
            "snapshot": _read(work / "snapshot.json"),
            "setup_tail": [line for line in lines if line.strip()][-3:],
            "user": next((line.split()[1] for line in lines if line.startswith("USER ")), ""),
            "codes": codes,
            "outputs": {
                cmd: {
                    "stdout": _read(work / f"{cmd}.json"),
                    "stderr": _read(work / f"{cmd}.err"),
                }
                for cmd in COMMANDS
            },
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _read(path: Path) -> str:
    return path.read_text(errors="replace") if path.exists() else ""


def judge(result: dict) -> list[str]:
    """Problems with one target's run, or none. A problem is never hidden as a pass."""
    if result["setup_failed"]:
        return [f"setup failed: {' | '.join(result['setup_tail'])}"]
    problems = []
    if result["user"] != "1000":
        problems.append(f"ran as uid {result['user'] or '?'}, not 1000")
    for cmd in COMMANDS:
        code = result["codes"].get(cmd, "missing")
        if code not in {str(rc) for rc in EXIT_OK}:
            problems.append(f"{cmd} exited {code}")
        output = result["outputs"][cmd]
        if "Traceback" in output["stderr"]:
            last = output["stderr"].strip().splitlines()[-1:]
            problems.append(f"{cmd}: traceback, last line: {' '.join(last)}")
        try:
            report = json.loads(output["stdout"] or "null")
        except ValueError:
            problems.append(f"{cmd}: output isn't JSON")
            continue
        if not isinstance(report, dict) or report.get("status") not in ("ok", "partial", "error"):
            problems.append(f"{cmd}: no report status")
    return problems


def trimmed(snapshot: str) -> dict | None:
    """The packages snapshot, with each command's output cut to its first lines, for a fixture."""
    try:
        data = json.loads(snapshot)
    except ValueError:
        return None
    for source in data.get("sources", {}).values():
        source["stdout"] = "\n".join(source["stdout"].splitlines()[:FIXTURE_LINES]) + "\n"
    return data


def summarise(name: str, result: dict) -> None:
    refresh = f", refresh exit {result['refresh']}" if result["refresh"] else ""
    print(f"== {name}  container exit {result['podman_rc']}, uid {result['user'] or '?'}{refresh}")
    for cmd in COMMANDS:
        try:
            report = json.loads(result["outputs"][cmd]["stdout"] or "null") or {}
        except ValueError:
            report = {}
        print(f"  {cmd}: exit {result['codes'].get(cmd, '?')}, status={report.get('status')}")
        for check in report.get("checks", []):
            reason = f" ({check['reason']})" if check.get("reason") else ""
            print(f"    {check['status']:<12} {check['id']}{reason}")
        for finding in report.get("findings", []):
            print(f"    finding {finding['severity']}: {finding['title']}")
        for error in report.get("errors", []):
            print(f"    error: {error}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("targets", nargs="*", help=f"Any of: {', '.join(TARGETS)}")
    parser.add_argument("--refresh", action="store_true", help="Refresh package lists first.")
    parser.add_argument("--record", type=Path, help="Save trimmed packages snapshots here.")
    args = parser.parse_args(argv)
    chosen = args.targets or list(TARGETS)
    unknown = [name for name in chosen if name not in TARGETS]
    if unknown:
        print(f"Unknown target(s): {', '.join(unknown)}. Choose from: {', '.join(TARGETS)}")
        return 2
    failed = 0
    for name in chosen:
        result = run_target(name, TARGETS[name], refresh=args.refresh)
        summarise(name, result)
        problems = judge(result)
        for problem in problems:
            print(f"  PROBLEM {problem}")
        failed += bool(problems)
        if args.record and (data := trimmed(result["snapshot"])):
            args.record.mkdir(parents=True, exist_ok=True)
            (args.record / f"{name}.json").write_text(json.dumps(data, indent=1) + "\n")
    print(f"{len(chosen) - failed} of {len(chosen)} targets passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
