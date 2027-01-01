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
    def fake(path, _prefix, _cancel, **_options):
        yield from findings

    pane = lambda: CtfPane(analyzer=analyzer or fake, copier=copier)  # noqa: E731
    tool = type(TOOL)("ctf", "CTF", "", pane=pane)
    return AthenaApp(Discovery(tools=[tool]))


def status(app):
    return str(app.query_one("#ctf-status", Static).content)


def rows(app):
    """The findings, without the 'Next steps' guide that's always at the top."""
    table = app.query_one("#ctf-findings", DataTable)
    titles = [table.get_row_at(i)[2].plain for i in range(table.row_count)]
    return [title for title in titles if title != "Next steps"]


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

    def analyzer(path, _prefix, _cancel, **_options):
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

    def analyzer(path, prefix, _cancel, **_options):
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
        # y on the guide copies the first flag. Then the flag, the clue and the tip below it.
        await pilot.press("y", "down", "y", "down", "y", "down", "y")
        assert "no command" in status(app)
    assert copied == ["flag{x_y}", "flag{x_y}", "gdb ./b\nchecksec ./b"]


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

    def analyzer(_path, _prefix, cancel, **_options):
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
    data = json.loads(result.stdout)
    assert data["schema"] == "athena.report/1" and data["command"]["tool"] == "ctf"
    report = [item for item in data["findings"] if item["kind"] != "summary"]
    assert report[0]["title"] == "flag{cli_one}"


def test_cli_custom_prefix(tmp_path):
    (tmp_path / "a.txt").write_text("zzz{prefix_one}")
    result = runner.invoke(APP, ["ctf", "analyze", str(tmp_path), "--flag-prefix", "zzz"])
    assert "zzz{prefix_one}" in result.stdout


def test_cli_missing_path():
    assert runner.invoke(APP, ["ctf", "analyze", "/does/not/exist"]).exit_code == 1


def test_cli_nothing_found(tmp_path, monkeypatch):
    monkeypatch.setattr("athena.core.sandbox.available", lambda: True)
    assert "Nothing stood out" in runner.invoke(APP, ["ctf", "analyze", str(tmp_path)]).stdout


def test_cli_text_marks_tools_that_are_not_installed(tmp_path):
    from PIL import Image

    Image.new("RGB", (2, 2)).save(tmp_path / "a.png")
    result = runner.invoke(APP, ["ctf", "analyze", str(tmp_path / "a.png"), "--details"])
    assert "exiftool" in result.stdout


# ---- path completion


async def test_tab_completes_a_single_match_like_a_terminal(tmp_path):
    (tmp_path / "challenge").mkdir()
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press("p", *str(tmp_path / "cha"), "tab")
        await pilot.pause()
        field = app.query_one("#ctf-path", Input)
        assert field.value == str(tmp_path / "challenge") + "/"
        assert app.focused is field
        assert field.cursor_position == len(field.value)
        assert not app.query_one("#ctf-matches").display


async def test_tab_shows_suggestions_and_moves_through_them(tmp_path):
    (tmp_path / "flag1.txt").write_text("x")
    (tmp_path / "flag2.txt").write_text("x")
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press("p", *str(tmp_path / "f"), "tab")
        await pilot.pause()
        field = app.query_one("#ctf-path", Input)
        listing = app.query_one("#ctf-matches")
        assert field.value == str(tmp_path / "flag")
        assert listing.display
        assert listing.option_count == 2
        await pilot.press("tab")
        await pilot.pause()
        assert field.value == str(tmp_path / "flag1.txt")
        await pilot.press("tab")
        await pilot.pause()
        assert field.value == str(tmp_path / "flag2.txt")
        assert listing.highlighted == 1
        await pilot.press("tab")
        await pilot.pause()
        assert field.value == str(tmp_path / "flag1.txt")


async def test_typing_hides_suggestions_and_starts_a_new_completion(tmp_path):
    (tmp_path / "flag1.txt").write_text("x")
    (tmp_path / "flag2.txt").write_text("x")
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press("p", *str(tmp_path / "f"), "tab")
        await pilot.pause()
        await pilot.press("2")
        await pilot.pause()
        assert not app.query_one("#ctf-matches").display
        await pilot.press("tab")
        await pilot.pause()
        assert app.query_one("#ctf-path", Input).value == str(tmp_path / "flag2.txt")


async def test_escape_hides_suggestions_and_enter_analyses(tmp_path):
    (tmp_path / "flag1.txt").write_text("flag{picked_one}")
    (tmp_path / "flag2.txt").write_text("x")
    tool = type(TOOL)("ctf", "CTF", "", pane=CtfPane)
    app = AthenaApp(Discovery(tools=[tool]))
    async with app.run_test() as pilot:
        await pilot.press("p", *str(tmp_path / "f"), "tab", "tab", "enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert not app.query_one("#ctf-matches").display
        assert "flag{picked_one}" in rows(app)


async def test_clicking_a_suggestion_picks_it(tmp_path):
    (tmp_path / "flag1.txt").write_text("x")
    (tmp_path / "flag2.txt").write_text("x")
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("p", *str(tmp_path / "f"), "tab")
        await pilot.pause()
        listing = app.query_one("#ctf-matches")
        listing.highlighted = 1
        listing.action_select()
        await pilot.pause()
        assert app.query_one("#ctf-path", Input).value == str(tmp_path / "flag2.txt")
        assert not listing.display


async def test_tab_with_no_match_changes_nothing(tmp_path):
    app = make_app()
    async with app.run_test() as pilot:
        await pilot.press("p", *str(tmp_path / "nothing"), "tab")
        await pilot.pause()
        assert app.query_one("#ctf-path", Input).value == str(tmp_path / "nothing")


# ---- progress


async def test_save_and_load_round_trip_through_the_page(tmp_path):
    file = tmp_path / "progress.md"
    app = make_app(FLAG, CLUE)
    async with app.run_test(size=(120, 40)) as pilot:
        await analyze(app, pilot)
        await pilot.press("down", "d")  # The flag, below the guide.
        await pilot.press("n", *"tried gdb", "enter")
        await pilot.pause()
        await pilot.press("s")
        await pilot.pause()
        dialog_input = app.screen.query_one(Input)
        dialog_input.value = str(file)
        await pilot.press("enter")
        await pilot.pause()
        assert "Saved to" in status(app)
    assert file.exists()

    fresh = make_app()
    async with fresh.run_test(size=(120, 40)) as pilot:
        fresh.query_one("#tool-ctf").receive("load", str(file))
        await pilot.pause()
        assert rows(fresh) == ["flag{x_y}", "[red]Risky[/red]"]
        table = fresh.query_one("#ctf-findings", DataTable)
        assert table.get_row_at(0)[2].plain == "Next steps"  # Rebuilt, not saved.
        assert table.get_row_at(1)[0].plain.startswith("✓")
        assert "tried gdb" in str(fresh.query_one("#ctf-detail", Static).content)
        assert fresh.query_one("#ctf-path", Input).value == "/some/where"


async def test_loading_never_starts_an_analysis(tmp_path):
    from athena.domains.ctf.progress import Progress, save

    file = tmp_path / "p.md"
    save(Progress("ctf", "/evil/path", findings=[FLAG]), file)
    calls = []

    def analyzer(path, _prefix, _cancel, **_options):
        calls.append(path)
        return iter(())

    app = make_app(analyzer=analyzer)
    async with app.run_test() as pilot:
        app.query_one("#tool-ctf").receive("load", str(file))
        await pilot.pause()
        assert rows(app) == ["flag{x_y}"]
    assert calls == []


async def test_replacing_a_different_file_asks_first(tmp_path):
    file = tmp_path / "existing.md"
    file.write_text("keep me")
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("s")
        await pilot.pause()
        app.screen.query_one(Input).value = str(file)
        await pilot.press("enter")
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
    assert file.read_text() == "keep me"


async def test_loading_a_bad_file_is_explained_and_keeps_current_results(tmp_path):
    file = tmp_path / "bad.md"
    file.write_text("not progress")
    app = make_app(FLAG)
    async with app.run_test() as pilot:
        await analyze(app, pilot)
        app.query_one("#tool-ctf").receive("load", str(file))
        await pilot.pause()
        assert "isn't an Athena progress file" in status(app)
        assert rows(app) == ["flag{x_y}"]


async def test_done_mark_toggles(tmp_path):
    app = make_app(FLAG)
    async with app.run_test() as pilot:
        await analyze(app, pilot)
        table = app.query_one("#ctf-findings", DataTable)
        await pilot.press("d")
        assert "guide updates by itself" in status(app)  # The guide can't be marked.
        await pilot.press("down", "d")
        assert table.get_row_at(1)[0].plain.startswith("✓")
        await pilot.press("d")
        assert not table.get_row_at(1)[0].plain.startswith("✓")


def test_cli_save_then_load_file_is_valid(tmp_path):
    from athena.domains.ctf.progress import load

    (tmp_path / "a.txt").write_text("flag{saved_one}")
    file = tmp_path / "out" / "p.md"
    result = runner.invoke(APP, ["ctf", "analyze", str(tmp_path / "a.txt"), "--save", str(file)])
    assert result.exit_code == 0
    assert load(file, "ctf").findings[0].title == "flag{saved_one}"
    assert "Use with caution" in result.stdout


def test_cli_save_failure_exits_nonzero(tmp_path):
    (tmp_path / "blocker").write_text("x")
    result = runner.invoke(
        APP, ["ctf", "analyze", str(tmp_path / "blocker"), "--save", str(tmp_path / "blocker/p.md")]
    )
    assert result.exit_code == 1
