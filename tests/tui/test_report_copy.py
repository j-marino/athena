"""Copying from a report page: dragging with the mouse, and `c` and `y` from the keyboard."""

import json
from pathlib import Path

import pytest
from textual.app import App

from athena.contract import Action, Finding
from athena.core import clipboard
from athena.core import report_view as rv
from athena.tui.report_view import ReportItem, ReportView, Selectable, item_text

SNAPSHOT = Path(__file__).parents[1] / "recon" / "fixtures" / "layout-snapshot.json"


def finding(rule, severity, title, detail, *actions):
    return Finding(rule, title, "test", severity, "certain", "Looked.", title, detail, (), actions)


LOCK = Action(
    "doors.lock", "Lock it", ("lock", "--door", "back"), "changes_system", undo=("unlock",)
)
CHECK = Action("doors.look", "Look at it", ("look", "back"))


def report() -> rv.View:
    return rv.build(
        {"doors": "Doors"},
        [
            ("doors", finding("doors.a", "medium", "The back door is open", "Saw: it swings.")),
            ("doors", finding("doors.b", "high", "[bold]No lock", "Means: \x1b[31m", LOCK, CHECK)),
        ],
        [],
        rv.Words(subject="This house"),
    )


@pytest.fixture
def copied(monkeypatch):
    copies: list[str] = []
    monkeypatch.setattr(clipboard, "copy", copies.append)
    return copies


class Host(App):
    def compose(self):
        yield ReportView(summary_id="summary")


async def shown(pilot, app):
    await app.query_one(ReportView).show(report())
    await pilot.pause()
    return list(app.query(ReportItem))


async def test_dragging_over_a_finding_selects_its_text_and_copies_it(copied):
    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        items = await shown(pilot, app)
        # Worst first: "No lock" is the first finding.
        target = items[0]
        line = target.visual.text(target.size.width).splitlines()[0]
        start = line.index("[bold]No lock")
        await pilot.mouse_down(target, offset=(start, 0))
        await pilot.hover(target, offset=(start + 6, 0))
        await pilot.hover(target, offset=(start + len("[bold]No lock"), 0))
        await pilot.mouse_up(target, offset=(start + len("[bold]No lock"), 0))
        await pilot.pause()
        assert app.screen.get_selected_text() == "[bold]No lock"
        assert copied == ["[bold]No lock"]


async def test_every_piece_of_the_report_can_be_selected():
    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await shown(pilot, app)
        for piece in app.query(Selectable):
            piece.text_select_all()
            await pilot.pause()
            assert app.screen.get_selected_text(), piece
        app.query_one("#summary", Selectable).text_select_all()
        assert app.screen.get_selected_text().startswith("This house:")


async def test_c_copies_the_highlighted_finding_as_plain_text(copied):
    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        items = await shown(pilot, app)
        items[0].focus()
        await pilot.press("c")
        assert copied == [item_text(items[0].item)]
        text = copied[0]
        assert text.startswith("URGENT: [bold]No lock\nMeans: ")
        assert "Lock it:\n  $ lock --door back\n  To undo: unlock" in text
        assert "  $ look back" in text and "\x1b" not in text
        await pilot.press("down", "c")
        assert copied[-1] == "FIX: The back door is open\nSaw: it swings."


async def test_y_and_numbers_copy_one_command(copied):
    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        items = await shown(pilot, app)
        items[0].focus()
        await pilot.press("y", "2", "9")
        assert copied == ["lock --door back", "look back"]
        items[1].focus()
        await pilot.press("y")
        assert len(copied) == 2


async def test_without_wl_copy_the_terminal_is_asked_instead(monkeypatch):
    def broken(text):
        raise clipboard.ClipboardError("wl-copy isn't installed.")

    monkeypatch.setattr(clipboard, "copy", broken)
    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        items = await shown(pilot, app)
        items[1].focus()
        await pilot.press("c")
        assert app.clipboard == "FIX: The back door is open\nSaw: it swings."


async def test_the_recon_page_copies_and_keeps_quit_in_the_footer(monkeypatch, copied):
    from athena.domains.recon import report as recon_report
    from athena.tui.app import AthenaApp

    saved = json.loads(SNAPSHOT.read_text())
    monkeypatch.setattr(recon_report, "collect", lambda chosen, options=None: saved)
    app = AthenaApp(start=None)
    async with app.run_test(size=(100, 40)) as pilot:
        app.query_one("#tools").show_page("recon")
        for _ in range(60):
            await pilot.pause(0.05)
            if app.query(ReportItem):
                break
        first = app.query(ReportItem).first()
        first.focus()
        await pilot.pause()
        await pilot.press("c")
        assert copied and copied[0] == item_text(first.item)
        footer = app.screen._compositor.render_strips()[-1].text
        assert "q Quit" in footer
        card = app.query_one("#recon-card-hardware")
        card.text_select_all()
        await pilot.press("ctrl+c")
        assert copied[-1] == app.screen.get_selected_text() and "Hardware" not in copied[-1]
