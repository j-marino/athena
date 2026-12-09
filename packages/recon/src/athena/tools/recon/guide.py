"""The found-USB guide screen, opened by `u` on the Recon page. Owned by phase R2.

A stub until R2: it says the guide isn't built. The guide will be its own screen, one step at a
time, with the command to copy and Athena's check of the result below it (docs/recon-plan.md, 4).
Athena never runs the guide's commands.
"""

from textual.widget import Widget


def open_guide(page: Widget) -> None:
    page.notify("The found-USB guide isn't built yet.", title="Recon")
