import re
from datetime import date, datetime, timedelta

from rich.console import Console

from athena.contract import Report
from athena.core import agent_output
from athena.core.registry import Discovery
from athena.safety import probe
from athena.tools.tokens import TOOL
from athena.tools.tokens.pane import by_day, view
from athena.tui.app import AthenaApp

TODAY = date(2027, 1, 20)


def event(days_ago, command="overview all", agent="claude", source=5000, sent=1000, hits=0):
    when = datetime(2027, 1, 20, 12) - timedelta(days=days_ago)
    sizes = {"source_bytes": source, "emitted_bytes": sent, "dead_end_hits": hits}
    return {"ts": int(when.timestamp()), "subcommand": command, "agent": agent, **sizes}


def drawn(events, width=90):
    console = Console(width=width, record=True, file=open("/dev/null", "w"))
    console.print(view(events, TODAY))
    return console.export_text()


def test_savings_are_added_up_by_day_command_and_agent():
    events = [event(0), event(0, agent="codex"), event(3, "system boot", hits=2), event(99)]
    days = by_day(events, TODAY)
    assert len(days) == 14 and days[-1] == (TODAY, 8000) and days[-4][1] == 4000
    text = drawn(events)
    assert "1.0k to 1.4k tokens sent in 4 answers" in text
    assert "4.0k to 5.7k tokens saved at most, in the 4 that can be compared" in text
    assert "2 dead ends" in text and "codex" in text and "system boot" in text


def test_an_answer_with_no_source_claims_no_saving():
    text = drawn([event(0, "lib search", source=0)])
    assert "No comparison yet" in text and "no comparison" in text and "saved at most" not in text
    # It adds to what was sent, and never to what was saved.
    data = agent_output.summarize_agent_events([event(0), event(0, "lib search", source=0)])
    assert data["emitted_bytes"] == 2000 and data["saved_bytes"] == 4000


def test_an_answer_longer_than_its_source_is_not_hidden():
    assert re.search(r"-100 to -143 tokens saved", drawn([event(0, source=100, sent=500)]))


def test_short_numbers():
    numbers = (12, 1500, 2_300_000, -1500)
    assert [agent_output.short(n) for n in numbers] == ["12", "1.5k", "2.3M", "-1.5k"]


def test_old_lines_that_only_compared_with_json_are_not_compared():
    folder = agent_output.settings.state_dir()
    folder.mkdir(parents=True)
    line = '{"ts": 1, "subcommand": "x", "raw_bytes": 90000, "emitted_bytes": 10}\n'
    (folder / agent_output.LOG_NAME).write_text(line)
    data = agent_output.summarize_agent_events()
    assert data["runs"] == 1 and data["compared_runs"] == 0 and data["saved_bytes"] == 0


def test_only_what_system_programs_printed_is_counted_and_up_to_a_limit(monkeypatch):
    monkeypatch.setattr(probe, "_read_so_far", 0)
    probe._count(b"x" * 100)
    probe._count(b"x" * 1_000_000)
    report = Report("system", "boot", "ok", {}, (), (), ())
    text = agent_output.emit_report(report, fmt="agent")
    [logged] = agent_output.agent_events()
    assert logged["source_bytes"] == 100 + probe.SHOWN_BYTES
    assert logged["emitted_bytes"] == len(text.encode())


async def test_the_page_follows_the_log(monkeypatch):
    monkeypatch.setenv("CLAUDECODE", "1")
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(100, 30)) as pilot:
        assert "Nothing measured yet" in str(app.query_one("#tokens-text").visual)
        agent_output.log_agent_event("system journal", [], 3000, 90000)
        app.query_one("TokensPane").focus()
        await pilot.press("f5")
        await pilot.pause(0.1)
        rows = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
        assert "21.8k to 31.1k tokens saved" in rows
        assert "system journal" in rows and "claude" in rows
