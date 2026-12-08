"""What the shell hook costs at each prompt, when no assistant is running. Budget: 50 µs.

Runs the hook's prompt function many times in each installed shell, minus an empty loop, in a
temporary runtime folder, so nothing real is touched.
"""

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import athena.core.terminal as terminal

RUNS = 2000
PROMPT_FUNCTIONS = {"zsh": "_athena_precmd", "bash": "_athena_prompt"}


def seconds(shell: str, script: str, runtime: str) -> float:
    start = time.perf_counter()
    subprocess.run(
        [shell, "-c", script],
        env={"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": runtime, "HOME": runtime},
        capture_output=True,
        check=True,
    )
    return time.perf_counter() - start


def main() -> None:
    with tempfile.TemporaryDirectory() as runtime:
        for shell, function in PROMPT_FUNCTIONS.items():
            if shutil.which(shell) is None:
                print(f"{shell}: not installed")
                continue
            hook = Path(runtime) / f"hook.{shell}"
            hook.write_text(terminal.hook(shell))
            loop = f"i=0; while [ $i -lt {RUNS} ]; do {{}}; i=$((i+1)); done"
            with_hook = f". {hook}; " + loop.format(function)
            empty = loop.format(":")
            cost = seconds(shell, with_hook, runtime) - seconds(shell, empty, runtime)
            print(f"{shell}: {cost / RUNS * 1e6:8.1f} µs per prompt")


if __name__ == "__main__":
    main()
