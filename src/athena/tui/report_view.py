"""A findings report on a TUI page, with the same layout as on the command line.

`athena.core.report_view` builds the view and its Rich pieces. This puts them on a page: the
summary at the top, then each section's heading and what needs attention, explained in full, with
what's fine folded under it in a `Collapsible` ("2 fine items", or "2 INFO items"), collapsed. So
a page opens on what matters, and one key shows the rest.

    report = ReportView(summary_id="my-summary")   # in compose()
    await report.show(view, after=[footer_renderable])   # from the main thread

Every piece is a `Static` with `markup=False`, holding `Text(...)` built from sanitized strings.
"""

from collections.abc import Iterable

from rich.console import Group
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Collapsible, Static

from athena.core import report_view as rv


def section_widgets(view: rv.View, opened: Iterable[str] = ()) -> list[Widget]:
    """Per section: its heading and what needs attention, then what's fine, folded.

    Folds named in `opened` (by section name) start open, so a page that reads again every few
    seconds doesn't close what a person opened.
    """
    opened = set(opened)
    parts: list[Widget] = []
    for section in view.sections:
        attention = section.shown(include_ok=False)
        top = [rv.heading(section, unicode=True), *rv.items(attention, True)]
        parts.append(Static(Group(*top), classes="report-part", markup=False))
        fine = section.fine
        if fine:
            inside = Static(Group(*rv.items(fine, True)), markup=False)
            fold = Collapsible(
                inside,
                title=rv.fine_items(len(fine), view.words),
                collapsed=section.name not in opened,
                name=section.name,
            )
            parts.append(fold)
    return parts


class ReportView(Vertical):
    """The summary, then every section. `show` replaces what's there."""

    DEFAULT_CSS = """
    ReportView { height: auto; }
    ReportView .report-body { height: auto; }
    ReportView .report-part { margin-top: 1; }
    ReportView Collapsible { border: none; padding: 0; margin: 0 0 0 2; background: transparent; }
    ReportView Collapsible > Contents { padding: 0; }
    """

    def __init__(self, placeholder: str = "Reading...", summary_id: str | None = None, **kwargs):
        super().__init__(**kwargs)
        self._placeholder = placeholder
        self._summary_id = summary_id
        self._shown: tuple | None = None

    def compose(self) -> ComposeResult:
        yield Static(self._placeholder, id=self._summary_id, classes="report-summary", markup=False)
        yield Vertical(classes="report-body")

    async def show(self, view: rv.View, after: Iterable = ()) -> None:
        """Show a view. `after` is more Rich renderables, each in its own block at the end.

        The same view again changes nothing, and folds a person opened stay open.
        """
        after = list(after)
        if self._shown is not None and self._shown == (view, after):
            return
        self._shown = (view, after)
        opened = [fold.name for fold in self.query(Collapsible) if not fold.collapsed]
        self.query_one(".report-summary", Static).update(Group(*rv.summary(view)))
        parts = section_widgets(view, opened)
        parts += [Static(part, classes="report-part", markup=False) for part in after]
        await self._replace(parts)

    async def message(self, text: str) -> None:
        """Only a line of text, like "Nothing to show", in place of a report."""
        self._shown = None
        self.query_one(".report-summary", Static).update(Text(text))
        await self._replace([])

    async def _replace(self, parts: list[Widget]) -> None:
        body = self.query_one(".report-body", Vertical)
        await body.remove_children()
        await body.mount_all(parts)
