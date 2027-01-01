"""Runs the real watcher against a fake wl-paste, so your actual clipboard is never touched."""

import asyncio
import os
import stat
import textwrap

import pytest

from athena.core import clipboard
from athena.core.clipboard import ClipboardError, read_change, watch_clipboard

FAKE = """\
    #!/bin/sh
    dir="{directory}"
    case "$1" in
      --watch)
        echo $$ > "$dir/watch.pid"
        i=0
        while [ "$i" -lt "$(cat "$dir/changes")" ]; do echo; i=$((i+1)); done
        [ -f "$dir/exit_after" ] && exit 0
        exec sleep 60
        ;;
      --list-types)
        cat "$dir/types"
        ;;
      *)
        echo read >> "$dir/reads"
        cat "$dir/content"
        ;;
    esac
"""


@pytest.fixture
def fake(tmp_path, monkeypatch):
    script = tmp_path / "wl-paste"
    script.write_text(textwrap.dedent(FAKE.format(directory=tmp_path)))
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(clipboard, "_last_copied", None)
    (tmp_path / "changes").write_text("1")
    (tmp_path / "types").write_text("text/plain\n")
    (tmp_path / "content").write_text("hello")
    return tmp_path


def was_read(fake):
    return (fake / "reads").exists()


async def test_text_change(fake):
    assert (await read_change()).text == "hello"


async def test_secret_is_never_read(fake):
    (fake / "types").write_text("text/plain\nx-kde-passwordManagerHint\n")
    change = await read_change()
    assert change.text is None
    assert "secret" in change.skipped
    assert not was_read(fake)


async def test_non_text_is_never_read(fake):
    (fake / "types").write_text("image/png\n")
    change = await read_change()
    assert change.text is None
    assert not was_read(fake)


async def test_oversized_text_is_skipped(fake):
    (fake / "content").write_text("x" * (clipboard.MAX_WATCHED_BYTES + 1))
    change = await read_change()
    assert change.text is None
    assert "too long" in change.skipped


async def test_text_arriving_in_several_chunks_is_read_whole(fake):
    script = fake / "wl-paste"
    body = script.read_text().replace(
        'cat "$dir/content"', 'cat "$dir/content"; sleep 0.2; cat "$dir/content"'
    )
    script.write_text(body)
    (fake / "content").write_text("x" * 40_000)
    change = await read_change()
    assert change.text is None and "too long" in change.skipped
    (fake / "content").write_text("ab")
    assert (await read_change()).text == "abab"


async def test_blank_or_empty_clipboard(fake):
    (fake / "content").write_text("  \n")
    assert (await read_change()).text is None
    (fake / "types").write_text("")
    assert (await read_change()).text is None


async def test_watcher_yields_each_change_and_always_stops_the_process(fake):
    (fake / "changes").write_text("2")
    watcher = watch_clipboard()
    assert (await anext(watcher)).text == "hello"
    assert (await anext(watcher)).text == "hello"
    pid = int((fake / "watch.pid").read_text())
    os.kill(pid, 0)
    await watcher.aclose()
    await asyncio.sleep(0.05)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


async def test_cancelling_the_watcher_stops_the_process(fake):
    async def consume():
        async for _ in watch_clipboard():
            pass

    task = asyncio.create_task(consume())
    while not (fake / "watch.pid").exists():
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.2)
    pid = int((fake / "watch.pid").read_text())
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await asyncio.sleep(0.05)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


async def test_text_athena_copied_itself_is_ignored(fake, monkeypatch):
    monkeypatch.setattr(clipboard, "_last_copied", "hello")
    (fake / "changes").write_text("1")
    (fake / "exit_after").write_text("")
    with pytest.raises(ClipboardError, match="stopped unexpectedly"):
        await anext(watch_clipboard())


async def test_missing_wl_paste_is_explained(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(ClipboardError, match="wl-paste isn't installed"):
        await anext(watch_clipboard())
