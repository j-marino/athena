from pathlib import Path

import pytest
from textual.widgets import DataTable, OptionList, Static

from athena.core import recipes, sandbox
from athena.core.registry import Discovery
from athena.tools.ctf import TOOL as CTF
from athena.tools.ctf.findings import Finding
from athena.tools.ctf.pane import CtfPane
from athena.tui.app import AthenaApp
from athena.tui.recipes_ui import HistoryDialog, RecipesDialog

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")
CAT = "# athena: title = Show it\n# athena: when = text\ncat {file}\n"


def add_recipe(section, name, text, user=True):
    root = recipes.user_dir() if user else recipes.BUILTIN_DIR
    (root / section).mkdir(parents=True, exist_ok=True)
    (root / section / f"{name}.sh").write_text(text)


@pytest.fixture
def challenge(tmp_path):
    (tmp_path / "a.txt").write_text("flag{shown_once}\n")
    return tmp_path


def rows(app, section):
    table = app.query_one(f"#{section}-findings", DataTable)
    return [
        (table.get_row_at(i)[0].plain, table.get_row_at(i)[2].plain) for i in range(table.row_count)
    ]


async def scan(app, pilot, path):
    await pilot.press("p", *str(path), "enter")
    await app.workers.wait_for_complete()
    await pilot.pause(0.2)


@needs_sandbox
async def test_a_folder_of_recipes_becomes_its_own_section(challenge):
    add_recipe("forensics", "show", CAT)
    app = AthenaApp(Discovery(tools=[]), sections=recipes.section_names())
    async with app.run_test(size=(140, 40)) as pilot:
        sidebar = app.query_one("#tools", OptionList)
        assert sidebar.get_option_at_index(0).prompt == "Forensics"
        await scan(app, pilot, challenge)
        assert ("flag?", "flag{shown_once}") in rows(app, "forensics")
        assert ("ran", "Show it") in rows(app, "forensics")


@needs_sandbox
async def test_findings_from_athena_and_a_recipe_are_shown_once(challenge):
    add_recipe("ctf", "show", CAT)
    flag = Finding("a.txt", "flag", "misc", "flag{shown_once}", "Found as plain text.")

    def analyzer(_path, _prefix, _cancel, **_options):
        yield flag

    tool = type(CTF)("ctf", "CTF", "", pane=lambda: CtfPane(analyzer=analyzer))
    app = AthenaApp(Discovery(tools=[tool]))
    async with app.run_test(size=(140, 40)) as pilot:
        await scan(app, pilot, challenge)
        assert [title for kind, title in rows(app, "ctf") if kind == "flag?"] == [
            "flag{shown_once}"
        ]


async def test_recipes_can_be_turned_off_from_the_dialog():
    add_recipe("ctf", "show", CAT, user=False)
    app = AthenaApp(Discovery(tools=[CTF]))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("r")
        await pilot.pause()
        assert isinstance(app.screen, RecipesDialog)
        await pilot.press("t")
        await pilot.pause()
        assert (recipes.user_dir() / "ctf" / "show.disabled").exists()
        assert not recipes.load_section("ctf").get("show").enabled
        await pilot.press("x")  # Athena's own can't be removed, only turned off.
        await pilot.pause()
        assert (recipes.BUILTIN_DIR / "ctf" / "show.sh").exists()


@needs_sandbox
async def test_a_run_from_the_history_can_be_run_again(challenge):
    add_recipe("forensics", "show", CAT)
    app = AthenaApp(Discovery(tools=[]), sections=["forensics"])
    async with app.run_test(size=(140, 40)) as pilot:
        await scan(app, pilot, challenge)
        await pilot.press("h")
        await pilot.pause()
        assert isinstance(app.screen, HistoryDialog)
        assert "flag{shown_once}" in str(app.screen.query_one("#output", Static).content)
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause(0.2)
        assert "Done" in str(app.query_one("#forensics-status", Static).content)


async def test_c_copies_the_full_path_of_a_finding(tmp_path):
    copied = []
    finding = Finding("inner/a.bin", "clue", "misc", "Something")

    def analyzer(_path, _prefix, _cancel, **_options):
        yield finding

    pane = lambda: CtfPane(analyzer=analyzer, copier=copied.append)  # noqa: E731
    app = AthenaApp(Discovery(tools=[type(CTF)("ctf", "CTF", "", pane=pane)]))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("R")  # The finding is in a subfolder.
        await scan(app, pilot, tmp_path)
        await pilot.press("down", "c")  # The finding, below the guide.
        await pilot.pause()
    assert copied == [str(tmp_path / "inner" / "a.bin")]


async def test_recursive_is_off_until_turned_on(tmp_path):
    calls = []

    def analyzer(_path, _prefix, _cancel, **options):
        calls.append(options["recursive"])
        return iter(())

    pane = lambda: CtfPane(analyzer=analyzer)  # noqa: E731
    app = AthenaApp(Discovery(tools=[type(CTF)("ctf", "CTF", "", pane=pane)]))
    async with app.run_test(size=(140, 40)) as pilot:
        await scan(app, pilot, tmp_path)
        await pilot.press("escape", "R")
        await pilot.pause()
        await scan(app, pilot, tmp_path)
    assert calls == [False, True]


async def test_o_offers_learning_links_and_opens_the_chosen_one(tmp_path):
    opened = []
    finding = Finding("chal", "clue", "pwn", "No stack canary, so a buffer overflow may work")

    def analyzer(_path, _prefix, _cancel, **_options):
        yield finding

    pane = lambda: CtfPane(analyzer=analyzer)  # noqa: E731
    app = AthenaApp(Discovery(tools=[type(CTF)("ctf", "CTF", "", pane=pane)]), opener=opened.append)
    async with app.run_test(size=(140, 40)) as pilot:
        await scan(app, pilot, tmp_path)
        await pilot.press("down")  # The finding, below the guide.
        await pilot.pause()
        detail = str(app.query_one("#ctf-detail", Static).content)
        assert "Potential learning resources" in detail and "canaries" in detail
        await pilot.press("o")
        await pilot.pause()
        assert opened == []  # Nothing opens until one is chosen.
        await pilot.press("enter")
        await pilot.pause()
    assert len(opened) == 1 and "canaries" in opened[0]


async def test_turning_recursive_on_continues_the_scan_instead_of_redoing_it(tmp_path):
    (tmp_path / "inner").mkdir()
    (tmp_path / "top.txt").write_text("x")
    (tmp_path / "inner" / "deep.txt").write_text("x")
    calls = []

    def analyzer(path, _prefix, _cancel, recursive=False, **_options):
        calls.append((path, recursive))
        from pathlib import Path

        root = Path(path)
        yield Finding(f"{root.name}-file.txt", "clue", "misc", f"Clue in {root.name}", "d")
        if not recursive:
            from athena.core.findings import skipped_subfolders

            yield skipped_subfolders(1)

    pane = lambda: CtfPane(analyzer=analyzer)  # noqa: E731
    app = AthenaApp(Discovery(tools=[type(CTF)("ctf", "CTF", "", pane=pane)]))
    async with app.run_test(size=(140, 40)) as pilot:
        await scan(app, pilot, tmp_path)
        titles = [title for _kind, title in rows(app, "ctf")]
        assert f"Clue in {tmp_path.name}" in titles and "1 subfolder wasn't scanned" in titles
        await pilot.press("escape", "R")
        await app.workers.wait_for_complete()
        await pilot.pause(0.2)
        titles = [title for _kind, title in rows(app, "ctf")]
        assert "Clue in inner" in titles and "1 subfolder wasn't scanned" not in titles
        files = [
            app.query_one("#ctf-findings", DataTable).get_row_at(i)[1].plain
            for i in range(app.query_one("#ctf-findings", DataTable).row_count)
        ]
        assert "inner/inner-file.txt" in files
        # Off hides subfolder findings without scanning, and on shows them again from the cache.
        await pilot.press("R")
        await pilot.pause()
        assert "Clue in inner" not in [title for _kind, title in rows(app, "ctf")]
        await pilot.press("R")
        await pilot.pause()
        assert "Clue in inner" in [title for _kind, title in rows(app, "ctf")]
        # F5 starts again from scratch, recursively now.
        await pilot.press("f5")
        await app.workers.wait_for_complete()
        await pilot.pause(0.2)
    assert calls == [
        (str(tmp_path), False),
        (str(tmp_path / "inner"), True),
        (str(tmp_path), True),
    ]


async def test_w_writes_a_writeup_and_v_opens_a_saved_image(tmp_path):
    image = tmp_path / "artifacts" / "plane.png"
    image.parent.mkdir()
    image.write_bytes(b"\x89PNG\r\n\x1a\n")
    found = [
        Finding(
            "a.png",
            "clue",
            "stego",
            "One bit plane holds a picture or text",
            "detail",
            (),
            (str(image),),
        ),
        Finding("a.png", "flag", "misc", "flag{seen_in_a_plane}", "Found as plain text."),
    ]

    def analyzer(_path, _prefix, _cancel, **_options):
        yield from found

    opened = []
    pane = CtfPane(analyzer=analyzer)
    pane._image_opener = lambda file, _root: opened.append(file)
    app = AthenaApp(Discovery(tools=[type(CTF)("ctf", "CTF", "", pane=lambda: pane)]))
    async with app.run_test(size=(140, 40)) as pilot:
        await scan(app, pilot, tmp_path)
        table = app.query_one("#ctf-findings", DataTable)
        row = next(i for i in range(table.row_count) if "bit plane" in table.get_row_at(i)[2].plain)
        table.move_cursor(row=row)
        await pilot.press("v", "w")
        await pilot.pause()
        assert opened == [image]
        status = str(app.query_one("#ctf-status", Static).content)
    written = next(Path(status.removeprefix("Wrote ")).parent.glob("*.writeup.md"))
    assert "flag{seen_in_a_plane}" in written.read_text()
