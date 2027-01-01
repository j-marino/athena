"""Runs file analysis in a separate process, inside the sandbox, and streams findings back.

There are two reasons. Analysis spends long stretches in C code (regex, image decoding) that holds
Python's global lock, which would freeze the TUI in a thread. And that C code, like Pillow's image
decoders, reads files from strangers, so a crafted file could exploit a bug in it. Inside the
sandbox, that would reach no network, no home folder and only the files being scanned.

Everything comes back as JSON, checked on arrival. A compromised worker can only send text. It
couldn't use pickle, which runs code when it's read, and that would be a way out of the sandbox.

Without bubblewrap the worker still runs, with your normal access, and a warning says so.
"""

import importlib
import json
import os
import subprocess
import sys
import threading
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, BinaryIO

from athena.core import sandbox
from athena.core.distro import install_hint
from athena.core.findings import KIND_ORDER, Finding, valid_rule

_YIELD, _ERROR, _DONE = "yield", "error", "done"
_TEXT_FIELDS = ("path", "kind", "category", "title", "detail")
# More than any finding needs, so a misbehaving worker can't fill the memory.
MAX_FRAME_BYTES = 16 * 1024 * 1024
NO_SANDBOX_TITLE = "File checks ran without a sandbox"


class IsolationError(Exception):
    """The separate process ended without finishing, or sent something that isn't valid."""


def _resolve(function: Callable) -> str | None:
    """The name another process can import a function by, or None if it can't."""
    module = getattr(function, "__module__", "")
    name = getattr(function, "__qualname__", "")
    if not module.startswith("athena.") or not name or "." in name or "<" in name:
        return None
    try:
        found = getattr(importlib.import_module(module), name)
    except (ImportError, AttributeError):
        return None
    return f"{module}:{name}" if found is function else None


def can_isolate(function: Callable) -> bool:
    """Only Athena's own functions, importable by name, can run in another process."""
    return _resolve(function) is not None


def _encode(value: Any) -> Any:
    if isinstance(value, frozenset | set):
        return {"$set": sorted(value)}
    return value


def _decode(value: Any) -> Any:
    if isinstance(value, dict) and set(value) == {"$set"}:
        return frozenset(value["$set"])
    return value


def finding_from(data: Any) -> Finding:
    """A finding sent by the worker. It could have been compromised, so nothing is assumed."""
    if not isinstance(data, dict) or not all(isinstance(data.get(f), str) for f in _TEXT_FIELDS):
        raise IsolationError("The analysis sent something that isn't a finding.")
    if data["kind"] not in KIND_ORDER:
        raise IsolationError("The analysis sent a finding of an unknown kind.")
    lists = []
    for field in ("commands", "files"):
        items = data.get(field, [])
        if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
            raise IsolationError("The analysis sent a finding with a bad list.")
        lists.append(tuple(items))
    rule = data.get("rule", "")
    if rule and not valid_rule(rule):
        raise IsolationError("The analysis sent a finding with a bad rule id.")
    return Finding(*(data[field] for field in _TEXT_FIELDS), *lists, rule=rule)


def error_from(type_name: Any, message: Any) -> Exception:
    """An error from the worker, as its own type only if that's one of Athena's already loaded.

    Modules are never imported because the worker named them.
    """
    text = message if isinstance(message, str) else "The analysis failed."
    module_name, _, name = type_name.partition(":") if isinstance(type_name, str) else ("", "", "")
    module = sys.modules.get(module_name) if module_name.startswith("athena.") else None
    kind = getattr(module, name, None) if module and name.isidentifier() else None
    if isinstance(kind, type) and issubclass(kind, Exception):
        try:
            return kind(text)
        except Exception:  # noqa: BLE001 - its constructor may want something else
            pass
    return IsolationError(text)


def _target_of(args: tuple) -> Path | None:
    return Path(args[0]) if args and isinstance(args[0], str) else None


def stream(
    function: Callable[..., Iterator[Any]], *args: Any, stop: threading.Event, **kwargs: Any
) -> Iterator[Finding]:
    """Yield what function(*args, cancel, **kwargs) yields, running it in another process.

    The first argument is the path being scanned, the only one of your files the worker can see.
    Setting stop ends the process straight away. Exceptions are raised again here.
    """
    name = _resolve(function)
    if name is None:
        raise IsolationError("Only Athena's own functions can run in another process.")
    command = [sys.executable, "-m", __name__]
    target = _target_of(args)
    prefix = sandbox.worker_prefix(target) if target is not None else None
    if prefix is None:
        yield Finding(
            "",
            "warning",
            "misc",
            NO_SANDBOX_TITLE,
            "bubblewrap isn't installed or can't run here, so Athena read these files with your "
            "normal access. A crafted file could exploit a bug in an image decoder. Install it "
            f"with: {install_hint('bubblewrap')}",
        )
    else:
        command = [*prefix, *command]
    process = subprocess.Popen(
        command,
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
            request = {
                "function": name,
                "args": [_encode(arg) for arg in args],
                "kwargs": {key: _encode(value) for key, value in kwargs.items()},
            }
            process.stdin.write(json.dumps(request).encode() + b"\n")
        while True:
            line = process.stdout.readline(MAX_FRAME_BYTES + 1)
            if not line:
                if stop.is_set():
                    return
                raise IsolationError(
                    f"The analysis stopped unexpectedly (exit code {process.wait()})."
                )
            if len(line) > MAX_FRAME_BYTES:
                raise IsolationError("The analysis sent too much at once.")
            try:
                frame = json.loads(line)
                kind = frame["kind"]
            except (ValueError, KeyError, TypeError):
                raise IsolationError("The analysis sent something unreadable.") from None
            if kind == _YIELD:
                yield finding_from(frame.get("value"))
            elif kind == _ERROR:
                raise error_from(frame.get("type"), frame.get("message"))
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
    request = json.loads(source.readline())
    module_name, _, name = request["function"].partition(":")
    function = getattr(importlib.import_module(module_name), name)
    args = [_decode(arg) for arg in request["args"]]
    kwargs = {key: _decode(value) for key, value in request["kwargs"].items()}
    try:
        for item in function(*args, threading.Event(), **kwargs):
            _send(output, {"kind": _YIELD, "value": item.to_dict()})
    except Exception as exc:  # noqa: BLE001 - every error is sent back to the caller
        kind = type(exc)
        type_name = f"{kind.__module__}:{kind.__qualname__}"
        _send(output, {"kind": _ERROR, "type": type_name, "message": str(exc)})
    else:
        _send(output, {"kind": _DONE})


def _send(output: BinaryIO, frame: dict) -> None:
    output.write(json.dumps(frame).encode() + b"\n")
    output.flush()


if __name__ == "__main__":
    # Results go over the real stdout. Anything else printed is sent to stderr, which is discarded.
    results = sys.stdout.buffer
    sys.stdout = sys.stderr
    warnings.simplefilter("ignore")
    try:
        _serve(sys.stdin.buffer, results)
    except BrokenPipeError:
        pass
    os._exit(0)
