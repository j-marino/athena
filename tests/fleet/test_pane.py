import json

from textual.widgets import OptionList, Static

from athena.core import agent_output, settings
from athena.core.registry import Discovery
from athena.tools.fleet import TOOL
from athena.tools.fleet.pane import EventTail, FleetPane
from athena.tui.app import AthenaApp
from athena.tui.widgets import ConfirmDialog


async def wait_for(pilot, test):
    for _ in range(100):
        if test():
            return
        await pilot.pause(0.03)
    assert test()


def shown(app):
    return "\n".join(
        str(widget.visual.text(80) if hasattr(widget.visual, "text") else widget.visual)
        for widget in app.query("#fleet-report Static")
    )


async def test_each_machine_has_its_own_report(tailnet):
    tailnet["Peer"]["a"]["DNSName"] = "[bold]server.example.ts.net."
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(120, 40)) as pilot:
        machines = app.query_one("#fleet-list", OptionList)
        await wait_for(pilot, lambda: machines.option_count == 3)
        await wait_for(pilot, lambda: "laptop (" in shown(app))
        names = [str(machines.get_option_at_index(n).prompt) for n in range(3)]
        assert any("[bold]server" in name for name in names)
        machines.highlighted = next(n for n, name in enumerate(names) if "phone" in name)
        await wait_for(pilot, lambda: "offline" in shown(app) and "laptop (" not in shown(app))


async def test_solo_mode_and_refresh_without_a_server(tailnet):
    tailnet["missing"] = True
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_for(pilot, lambda: "Solo mode" in shown(app))
        app.query_one(FleetPane).focus()
        await pilot.press("r")
        await pilot.pause()
        assert not isinstance(app.screen, ConfirmDialog)


async def test_agent_events_show_as_they_happen(tailnet):
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        agent_output.log_agent_event("lib preflight", [], 5000, 45)
        events = app.query_one("#fleet-events", Static)
        await wait_for(pilot, lambda: "lib preflight: 45 bytes" in str(events.visual))


def test_the_tail_reads_only_what_is_new_and_survives_rotation(monkeypatch):
    tail = EventTail()
    assert not tail.update()
    agent_output.log_agent_event("one", [], 10, 1)
    assert tail.update() and not tail.update()
    file = settings.state_dir() / agent_output.LOG_NAME
    line = json.dumps({"subcommand": "two", "raw_bytes": 9, "emitted_bytes": 2})
    with file.open("a") as opened:
        opened.write(line[:20])
    assert not tail.update()
    with file.open("a") as opened:
        opened.write(line[20:] + "\nnot json\n")
    assert tail.update()
    assert [text.split(":")[0] for text in tail.lines] == ["one", "two"]
    monkeypatch.setattr(agent_output, "MAX_LOG_BYTES", 1)
    agent_output.log_agent_event("three", [], 10, 1)
    assert tail.update() and tail.lines[-1].startswith("three")
