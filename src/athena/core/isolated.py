"""Runs a generator in a separate process and streams what it yields back.

File analysis spends long stretches inside C code (regex, image decoding) that holds Python's
global lock. Run in a thread, that freezes the TUI. A separate process can't block it.

This uses a plain subprocess with pipes rather than multiprocessing, which needs the real
stdout and stderr and fails once the TUI has taken them over.
"""

import pickle
import subprocess
import sys
import threading
import warnings
from collections.abc import Callable, Iterator
from typing import Any, BinaryIO

_YIELD, _ERROR, _DONE = "yield", "error", "done"


class IsolationError(Exception):
    """The separate process ended without finishing."""


def can_isolate(function: Callable) -> bool:
    """Only functions importable by name can be sent to another process."""
    try:
        pickle.dumps(function)
    except Exception:  # noqa: BLE001 - pickling can fail in many ways
        return False
    return True


def stream(
    function: Callable[..., Iterator[Any]], *args: Any, stop: threading.Event, **kwargs: Any
) -> Iterator[Any]:
    """Yield what function(*args, cancel, **kwargs) yields, running it in another process.

    Setting stop ends the process straight away. Exceptions are raised again here.
    """
    process = subprocess.Popen(
        [sys.executable, "-m", __name__],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    finished = threading.Event()

    def stop_when_asked() -> None:
        while not finished.wait(0.1):
            if stop.is_set():
                process.kill()
                return

    threading.Thread(target=stop_when_asked, daemon=True).start()
    try:
        assert process.stdin and process.stdout
        with process.stdin:
            pickle.dump((function, args, kwargs), process.stdin)
        while True:
            try:
                kind, value = pickle.load(process.stdout)
            except (EOFError, pickle.UnpicklingError):
                if stop.is_set():
                    return
                raise IsolationError(
                    f"The analysis stopped unexpectedly (exit code {process.wait()})."
                ) from None
            if kind == _YIELD:
                yield value
            elif kind == _ERROR:
                raise value
            else:
                return
    finally:
        finished.set()
        if process.poll() is None:
            process.kill()
        process.wait()
        if process.stdout:
            process.stdout.close()


def _serve(source: BinaryIO, output: BinaryIO) -> None:
    function, args, kwargs = pickle.load(source)
    try:
        for item in function(*args, threading.Event(), **kwargs):
            _send(output, _YIELD, item)
    except Exception as exc:  # noqa: BLE001 - every error is sent back to the caller
        _send(output, _ERROR, _sendable(exc))
    else:
        _send(output, _DONE, None)


def _send(output: BinaryIO, kind: str, value: Any) -> None:
    pickle.dump((kind, value), output)
    output.flush()


def _sendable(exc: Exception) -> Exception:
    try:
        pickle.loads(pickle.dumps(exc))
    except Exception:  # noqa: BLE001
        return IsolationError(str(exc))
    return exc


if __name__ == "__main__":
    # Results go over the real stdout. Anything else printed is sent to stderr, which is discarded.
    results = sys.stdout.buffer
    sys.stdout = sys.stderr
    warnings.simplefilter("ignore")
    try:
        _serve(sys.stdin.buffer, results)
    except BrokenPipeError:
        pass
