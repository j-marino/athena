import json

from textual.widgets import DataTable, Input, Static
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.clipboard import ClipboardChange, ClipboardError
from athena.core.registry import Discovery, discover
from athena.tools.ctf import TOOL
from athena.tools.ctf.findings import Finding
from athena.tools.ctf.pane import CtfPane
from athena.tui.app import AthenaApp

FLAG = Finding("a.txt", "flag", "misc", "flag{x_y}", "Found as plain text.")
CLUE = Finding("b", "clue", "pwn", "[red]Risky[/red]", "detail", ("gdb ./b", "checksec ./b"))
TIP = Finding("c", "tip", "misc", "No commands")


def make_app(*findings, analyzer=None, copier=lambda _text: None):
    def fake(path, _prefix, _cancel):
        yield from findings

    pane = lambda: CtfPane(analyzer=analyzer or fake, copier=copier)  # noqa: E731
    tool = type(TOOL)("ctf", "CTF", "", pane=pane)
    return AthenaApp(Discovery(tools=[tool]))


def status(app):
    return str(app.query_one("#ctf-status", Static).content)


def rows(app):
    table = app.query_one("#ctf-findings", DataTable)
    return [table.get_row_at(i)[2].plain for i in range(table.row_count)]


async def analyze(app, pilot, path="/some/where"):
    await pilot.press("p", *path, "enter")
    await app.workers.wait_for_complete()
    await pilot.pause()


async def test_findings_are_listed_with_flags_first_and_markup_is_literal():
    app = make_app(CLUE, FLAG)
    async with app.run_test() as pilot:
        await analyze(app, pilot)
        assert rows(app) == ["flag{x_y}", "[red]Risky[/red]"]
        assert "1 possible flags, 1 clues" in status(app)


async def test_nothing_is_read_until_a_path_is_entered():
    calls = []

    def analyzer(path, _prefix, _cancel):
        calls.append(path)
        return iter(())

    app = make_app(analyzer=analyzer)
    async with app.run_test() as pilot:
        await pilot.press("p", "a")
        await pilot.pause()
        assert calls == []
        await pilot.press("backspace", "enter")
        await pilot.pause()
        assert "Enter a file or folder" in status(app)
    assert calls == []


async def test_path_with_spaces_and_prefix_reach_the_analyzer():
    calls = []

    def analyzer(path, prefix, _cancel):
        calls.append((path, prefix))
        return iter(())

    app = make_app(analyzer=analyzer)
    async with app.run_test() as pilot:
        await pilot.press("f", *"MYCTF", "escape")
        await analyze(app, pilot, "/my folder")
    assert calls == [("/my folder", "MYCTF")]


async def test_detail_shows_commands_and_whether_they_are_installed():
    app = make_app(CLUE)
    async with app.run_test() as pilot:
        await analyze(app, pilot)
        detail = str(app.query_one("#ctf-detail", Static).content)
        assert "[red]Risky[/red]" in detail
        assert "$ gdb ./b" in detail


async def test_copy_gives_the_flag_or_the_commands():
    copied = []
    app = make_app(FLAG, CLUE, TIP, copier=copied.append)
    async with app.run_test() as pilot:
        await analyze(app, pilot)
        await pilot.press("y", "down", "y", "down", "y")
        assert "no command" in status(app)
    assert copied == ["flag{x_y}", "gdb ./b\nchecksec ./b"]


async def test_copy_failure_is_shown():
    def fail(_text):
        raise ClipboardError("wl-copy isn't installed")

    app = make_app(FLAG, copier=fail)
    async with app.run_test() as pilot:
        await analyze(app, pilot)
        await pilot.press("y")
        assert "wl-copy" in status(app)


async def test_new_analysis_replaces_the_old_results():
    app = make_app(FLAG)
    async with app.run_test() as pilot:
        await analyze(app, pilot)
        await analyze(app, pilot, "/other")
        assert rows(app) == ["flag{x_y}"]


async def test_real_analysis_of_a_real_folder(tmp_path):
    (tmp_path / "a.txt").write_text("flag{real_one}")
    tool = type(TOOL)("ctf", "CTF", "", pane=CtfPane)
    app = AthenaApp(Discovery(tools=[tool]))
    async with app.run_test() as pilot:
        await analyze(app, pilot, str(tmp_path))
        assert "flag{real_one}" in rows(app)


async def test_missing_folder_is_explained():
    tool = type(TOOL)("ctf", "CTF", "", pane=CtfPane)
    app = AthenaApp(Discovery(tools=[tool]))
    async with app.run_test() as pilot:
        await analyze(app, pilot, "/does/not/exist")
        assert "Can't find" in status(app)


async def test_stop_key():
    import threading

    started = threading.Event()

    def analyzer(_path, _prefix, cancel):
        yield FLAG
        started.set()
        cancel.wait(10)

    app = make_app(analyzer=analyzer)
    async with app.run_test() as pilot:
        await pilot.press("p", "a", "enter")
        await pilot.pause(0.1)
        await pilot.press("x")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "Stopped" in status(app)


async def test_ctf_mode_opens_on_the_path_with_the_assistant_on(tmp_path):
    (tmp_path / "a.txt").write_text("flag{ctf_mode}")

    async def watcher():
        yield ClipboardChange(skipped="waiting")

    app = AthenaApp(assist=True, watcher=watcher, start=("ctf", "analyze", str(tmp_path)))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await app.workers.wait_for_complete()
        await pilot.pause(0.2)
        assert app.query_one("#pages").current == "tool-ctf"
        assert app.query_one("#ctf-path", Input).value == str(tmp_path)
        assert "flag{ctf_mode}" in rows(app)
        assert app.query_one("#assistant").display


async def test_copied_path_can_be_sent_to_ctf_mode_from_the_assistant(tmp_path):
    (tmp_path / "a.txt").write_text("flag{from_assistant}")

    async def watcher():
        yield ClipboardChange(text=str(tmp_path))

    app = AthenaApp(watcher=watcher)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("A")
        await pilot.pause(0.2)
        await pilot.press("enter")
        await pilot.pause(0.2)
        await app.workers.wait_for_complete()
        await pilot.pause(0.2)
        assert "flag{from_assistant}" in rows(app)


# ---- command line

runner = CliRunner()
APP = build_app(discover())


def test_cli_json_report(tmp_path):
    (tmp_path / "a.txt").write_text("flag{cli_one}")
    result = runner.invoke(APP, ["ctf", "analyze", str(tmp_path), "--json"])
    assert json.loads(result.stdout)[0]["title"] == "flag{cli_one}"


def test_cli_custom_prefix(tmp_path):
    (tmp_path / "a.txt").write_text("zzz{prefix_one}")
    result = runner.invoke(APP, ["ctf", "analyze", str(tmp_path), "--flag-prefix", "zzz"])
    assert "zzz{prefix_one}" in result.stdout


def test_cli_missing_path():
    assert runner.invoke(APP, ["ctf", "analyze", "/does/not/exist"]).exit_code == 1


def test_cli_nothing_found(tmp_path):
    assert "Nothing stood out" in runner.invoke(APP, ["ctf", "analyze", str(tmp_path)]).stdout


def test_cli_text_marks_tools_that_are_not_installed(tmp_path):
    from PIL import Image

    Image.new("RGB", (2, 2)).save(tmp_path / "a.png")
    result = runner.invoke(APP, ["ctf", "analyze", str(tmp_path / "a.png")])
    assert "exiftool" in result.stdout
