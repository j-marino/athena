"""The Bluetooth search on the Recon page, started by `b`.

Pressing `b` only reads Bluetooth's state. If the service is stopped or the radio blocked, the page
shows the commands to run in a terminal, and nothing else happens. Once Bluetooth is ready, `b`
opens a question naming what the search does. Nothing transmits unless the person answers yes,
and it's asked every time. The search runs in a worker thread, so the page never freezes.

The page remembers the state from before the first `b`, in memory only, so after the person starts
the service and presses `b` again, the put-back commands still know it was off. It's forgotten
once a search has run. Search code stays in `bluetooth_scan.py`. If the owner turned on
remembering, the search is added to their Bluetooth memory, as from the CLI.
"""

import shlex

from textual.widget import Widget

from athena.domains.recon import report
from athena.tui.widgets import ConfirmDialog

SECONDS = 20


def question() -> str:
    from athena.tools.recon import bluetooth_memory as memory
    from athena.tools.recon import bluetooth_scan as bt

    what = bt.describe(SECONDS, page=True, remember=memory.enabled())
    return (
        f"{what}\n\nLooking for your phone? Open its Bluetooth settings and keep them open "
        f"while Athena searches.\n\nSearch for {SECONDS} seconds now?"
    )


def ask(page: Widget) -> None:
    from athena.tools.recon import bluetooth_scan as bt

    page.run_worker(lambda: _read(page, bt), thread=True, exclusive=True, group="bluetooth")


def _read(page: Widget, bt) -> None:
    state = bt.read_state()
    page.app.call_from_thread(_decide, page, bt, state)


def _decide(page: Widget, bt, state) -> None:
    before = getattr(page, "_bluetooth_before", None) or state
    why_not = bt.cannot(state)
    if why_not:
        page.notify(f"{why_not} Nothing was sent.", title="Bluetooth search")
        return
    steps = bt.first_steps(state)
    if steps:
        # Remembered for this page only, so the put-back commands know how it was.
        page._bluetooth_before = before
        commands = "\n".join(shlex.join(step.argv) for step in steps)
        page.notify(
            f"First, run this in a terminal. Athena never uses sudo:\n{commands}\n"
            "Then press b again.",
            title="Bluetooth search",
            timeout=20,
        )
        return

    def answered(yes: bool | None) -> None:
        if yes:
            page.notify(f"Searching for {SECONDS} seconds...", title="Bluetooth search")
            page.run_worker(
                lambda: _search(page, bt, before), thread=True, exclusive=True, group="bluetooth"
            )
        else:
            page.notify("Nothing was sent.", title="Bluetooth search")

    page.app.push_screen(ConfirmDialog(question()), answered)


def _search(page: Widget, bt, before) -> None:
    from athena.tools.recon import bluetooth_memory as memory

    names = bool(getattr(page, "_names", False))
    found = memory.add_to_result(bt.scan(SECONDS, names, remember=memory.enabled()))
    found["restore"] = bt.restore(before, bt.read_state())
    options = {"radio": {"names": names, "scan": found}}
    snapshot = report.collect(("radio",), options)
    judged = report.judge(snapshot)
    page.app.call_from_thread(_show, page, judged, found, snapshot["sections"])


def _show(page, judged: dict, found: dict, data: dict | None = None) -> None:
    page._bluetooth_before = None
    # The search's own data goes to the page too, so the map shows what it heard.
    page._show(judged, data)
    put_back = " Commands to put it back are in the Radio findings." if found["restore"] else ""
    kept = "Added to your Bluetooth memory." if "memory" in found else "Nothing was kept."
    page.notify(f"Done. {kept}{put_back}", title="Bluetooth search")
