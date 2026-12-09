"""The public lookup on the Recon page, started by `p`. Owned by phase R5.

A stub until R5: it says the lookup isn't built and contacts nothing. When built, it runs the
lookup in `public.py` in a worker thread, only because a person pressed the key, and fills the
Public card. The key's label must name the host it contacts. Network code stays in `public.py`.
"""

from textual.widget import Widget


def ask(page: Widget) -> None:
    page.notify("The public lookup isn't built yet, so nothing was contacted.", title="Recon")
