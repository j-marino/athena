"""The public lookup on the Recon page, started by `p`.

Pressing `p` only opens a question naming the host. Nothing is sent unless the person answers
yes, and it's asked again every time: there's no setting that turns it on for good. The lookup
runs in a worker thread, so the page never freezes, and fills the Public card. The answer lives
only on the page, and pressing F5 drops it. Network code stays in `public.py`.
"""

from textual.widget import Widget

from athena.domains.recon import report
from athena.domains.recon.public import HOST
from athena.tools.recon.cli_public import WHAT
from athena.tui.widgets import ConfirmDialog

QUESTION = f"{WHAT}\n\nAsk {HOST} now?"


def ask(page: Widget) -> None:
    def answered(yes: bool | None) -> None:
        if yes:
            page.notify(f"Asking {HOST}...", title="Recon")
            page.run_worker(lambda: _look_up(page), thread=True, exclusive=True, group="public")
        else:
            page.notify("Nothing was sent.", title="Recon")

    page.app.push_screen(ConfirmDialog(QUESTION), answered)


def _look_up(page: Widget) -> None:
    from athena.tools.recon import public

    fetched = public.lookup()
    judged = report.judge(report.collect(("public",), {"public": {"fetched": fetched}}))
    page.app.call_from_thread(_show, page, judged)


def _show(page, judged: dict) -> None:
    # The page keeps the other sections as they are, and adds this one beside them.
    page._show({**page._judged, **judged})
    page.notify(f"Done. Asked {HOST}. Nothing was kept.", title="Recon")
