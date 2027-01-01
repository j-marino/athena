from datetime import date, datetime, timedelta

from rich.console import Console

from athena.core import agent_output
from athena.core.registry import Discovery
from athena.tools.tokens import TOOL
from athena.tools.tokens.pane import by_day, short, view
from athena.tui.app import AthenaApp

TODAY = date(2027, 1, 20)


def event(days_ago, command="overview all", agent="claude", raw=5000, sent=1000, hits=0):
    when = datetime(2027, 1, 20, 12) - timedelta(days=days_ago)
    sizes = {"raw_bytes": raw, "emitted_bytes": sent, "dead_end_hits": hits}
    return {"ts": int(when.timestamp()), "subcommand": command, "agent": agent, **sizes}


def drawn(events, width=90):
    console = Console(width=width, record=True, file=open("/dev/null", "w"))
    console.print(view(events, TODAY))
    return console.export_text()


def test_savings_are_added_up_by_day_command_and_agent():
    events = [event(0), event(0, agent="codex"), event(3, "lib search", hits=2), event(99)]
    days = by_day(events, TODAY)
    assert len(days) == 14 and days[-1] == (TODAY, 2000) and days[-4][1] == 1000
    text = drawn(events)
    assert "~4.0k tokens saved" in text and "80% shorter than JSON" in text
    assert "2 dead ends" in text and "codex" in text and "lib search" in text


def test_an_answer_longer_than_its_json_is_not_hidden():
    """Tiny answers can come out longer. The page has to show that as a loss, not a saving."""
    text = drawn([event(0, raw=100, sent=500)])
    assert "-100 tokens saved" in text and "-400% shorter" in text


def test_short_numbers():
    assert [short(n) for n in (12, 1500, 2_300_000, -1500)] == ["12", "1.5k", "2.3M", "-1.5k"]


async def test_the_page_follows_the_log(monkeypatch):
    monkeypatch.setenv("CLAUDECODE", "1")
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(100, 30)) as pilot:
        assert "Nothing measured yet" in str(app.query_one("#tokens-text").visual)
        agent_output.log_agent_event("system journal", [], 90000, 3000)
        app.query_one("TokensPane").focus()
        await pilot.press("f5")
        await pilot.pause(0.1)
        rows = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
        assert "~21.8k tokens saved" in rows and "system journal" in rows and "claude" in rows
