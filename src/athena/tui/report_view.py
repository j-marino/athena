"""A findings report on a TUI page, with the same layout as on the command line.

`athena.core.report_view` builds the view and its Rich pieces. This puts them on a page: the
summary at the top, then each section's heading and what needs attention, explained in full, with
what's fine folded under it in a `Collapsible` ("2 fine items", or "2 INFO items"), collapsed. So
a page opens on what matters, and one key shows the rest.

    report = ReportView(summary_id="my-summary")   # in compose()
    await report.show(view, after=[footer_renderable])   # from the main thread

Every piece is a `Selectable`, holding `Text(...)` built from sanitized strings, so it's never
read as markup. Textual can only select and copy text it drew from `Text` or `Content`, never a
plain Rich renderable like `Hanging` or `Group`, so `RichLines` draws those into `Content` first.
That's what lets a person drag over any of it with the mouse.

Copying, by mouse or key, goes to the real clipboard through `core.clipboard` (wl-copy). Only if
that fails does it ask the terminal (OSC 52), which Konsole may ignore. Each finding is its own
`ReportItem`, so the keyboard can move through them too:

- Dragging selects text, and letting go copies it. `ctrl+c` copies the selection again.
- Up and down move between findings. `c` copies the finding, `y` its first command, and `1`
  to `9` its numbered command.
"""

from collections.abc import Iterable

from rich.console import Group, RenderableType
from rich.text import Text
from textual import events
from textual._context import active_app
from textual.actions import SkipAction
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.content import Content
from textual.css.styles import RulesMap
from textual.render import measure
from textual.selection import Selection
from textual.strip import Strip
from textual.style import Style
from textual.visual import RenderOptions, Visual
from textual.widget import Widget
from textual.widgets import Collapsible, Static

from athena.core import clipboard
from athena.core import report_view as rv
from athena.core.sanitize import sanitize, strip_ansi

# What the page's status line can say about copying.
COPY_HINT = "Drag to copy text. On a finding, c copies it and y its command (1-9 for more)."


class RichLines(Visual):
    """A Rich renderable drawn into `Content` lines at the width it's given.

    Textual selects text through `Content` alone. Drawing with Rich first keeps the report's own
    wrapping and hanging indents, and gives Textual plain lines it can highlight and copy.
    """

    def __init__(self, renderable: RenderableType) -> None:
        self._renderable = renderable
        self._drawn: tuple[int, Content] | None = None

    def content(self, width: int) -> Content:
        width = max(1, width)
        if self._drawn is None or self._drawn[0] != width:
            app = active_app.get()
            options = app.console_options.update(highlight=False).update_width(width)
            lines = []
            for segments in app.console.render_lines(self._renderable, options, pad=False):
                line = Text()
                for segment in segments:
                    if not segment.control:
                        line.append(segment.text, segment.style)
                line.rstrip()
                lines.append(line)
            joined = Text("\n").join(lines)
            self._drawn = (width, Content.from_rich_text(joined, console=app.console))
        return self._drawn[1]

    def text(self, width: int) -> str:
        return self.content(width).plain

    def get_optimal_width(self, rules: RulesMap, container_width: int) -> int:
        console = active_app.get().console
        return measure(console, self._renderable, container_width, container_width=container_width)

    def get_height(self, rules: RulesMap, width: int) -> int:
        return len(self.content(width).split(allow_blank=True))

    def render_strips(
        self, width: int, height: int | None, style: Style, options: RenderOptions
    ) -> list[Strip]:
        return self.content(width).render_strips(width, height, style, options)


def _visual(renderable: RenderableType | str) -> Visual | Text:
    if isinstance(renderable, str):
        return Text(renderable)
    if isinstance(renderable, Text):
        return renderable
    return RichLines(renderable)


def plain(text: str) -> str:
    """What reaches the clipboard: no escape sequences and no control characters."""
    return sanitize(strip_ansi(text))


def copy_text(widget: Widget, text: str, what: str = "the text") -> None:
    """Copy to the real clipboard, falling back to asking the terminal (OSC 52)."""
    text = plain(text)
    try:
        clipboard.copy(text)
    except clipboard.ClipboardError:
        widget.app.copy_to_clipboard(text)
        widget.app.notify(
            f"Asked the terminal to copy {what}, since wl-copy didn't work. If pasting gives "
            "nothing, your terminal blocks that: hold Shift and drag to select instead."
        )
        return
    widget.app.notify(f"Copied {what}.")


def item_text(item: rv.Item) -> str:
    """A finding as plain text: its status and title, what it says, and its commands."""
    word = rv.STATUS[item.status][0]
    lines = [f"{word}: {item.title}"]
    if item.detail:
        lines.append(item.detail)
    lines += item.unchecked
    for step in item.steps:
        lines += [f"{step.title}:", f"  $ {step.command}"]
        if step.notes:
            lines.append(f"  {step.notes}")
        if step.undo:
            lines.append(f"  {step.undo_label}{step.undo}")
    return "\n".join(lines)


class Selectable(Static):
    """A `Static` whose text the mouse can select, whatever Rich renderable it holds.

    Letting go of the mouse after a drag copies what was selected, since the terminal's own
    selection can't see into an app that takes the mouse.
    """

    def __init__(self, renderable: RenderableType | str = "", **kwargs) -> None:
        super().__init__(_visual(renderable), markup=False, **kwargs)

    def update(self, content: RenderableType | str = "", *, layout: bool = True) -> None:
        super().update(_visual(content), layout=layout)

    def get_selection(self, selection: Selection) -> tuple[str, str] | None:
        visual = self.visual
        if isinstance(visual, RichLines):
            return selection.extract(visual.text(self.size.width)), "\n"
        return super().get_selection(selection)

    def on_mouse_up(self, event: events.MouseUp) -> None:
        # The screen has already cleared the selection on a plain click, so only a drag is left.
        self.call_after_refresh(self._copy_selection)

    def _copy_selection(self) -> None:
        if self.is_attached and (text := self.screen.get_selected_text()):
            copy_text(self, text, "the selected text")


class ReportItem(Selectable, can_focus=True):
    """One finding. Focus it to copy it, or one of its commands, from the keyboard."""

    DEFAULT_CSS = """
    ReportItem:focus { background: $boost; }
    """
    BINDINGS = [
        Binding("down", "move(1)", "Next finding", show=False),
        Binding("up", "move(-1)", "Previous finding", show=False),
        Binding("c", "copy_item", "Copy finding", show=False),
        Binding("y", "copy_command(1)", "Copy command", show=False),
        *(
            Binding(str(number), f"copy_command({number})", f"Copy command {number}", show=False)
            for number in range(1, 10)
        ),
    ]

    def __init__(self, item: rv.Item, full: bool, **kwargs) -> None:
        super().__init__(Group(*rv.render_item(item, full)), **kwargs)
        self.item = item

    def action_move(self, step: int) -> None:
        chain = [widget for widget in self.screen.focus_chain if isinstance(widget, ReportItem)]
        if self not in chain:
            raise SkipAction()
        index = chain.index(self) + step
        if not 0 <= index < len(chain):
            # Past the first or last finding, the keys scroll the page as usual.
            raise SkipAction()
        chain[index].focus()

    def action_copy_item(self) -> None:
        copy_text(self, item_text(self.item), "the finding")

    def action_copy_command(self, number: int) -> None:
        steps = self.item.steps
        if not steps:
            self.app.notify("This finding has no commands to copy.")
            return
        if number > len(steps):
            self.app.notify(f"This finding has {len(steps)} command(s).")
            return
        copy_text(self, steps[number - 1].command, f"command {number}")


def _items(chosen: list[rv.Item]) -> list[Widget]:
    """One widget per item, spaced as `rv.spaced` spaces the printed report."""
    widgets: list[Widget] = []
    previous_long = False
    for number, item in enumerate(chosen):
        full = rv.is_full(item, True)
        long = len(list(rv.render_item(item, full))) > 1
        spaced = bool(number) and (long or previous_long)
        widgets.append(ReportItem(item, full, classes="report-item spaced" if spaced else ""))
        previous_long = long
    return widgets


def section_widgets(view: rv.View, opened: Iterable[str] = ()) -> list[Widget]:
    """Per section: its heading and what needs attention, then what's fine, folded.

    Folds named in `opened` (by section name) start open, so a page that reads again every few
    seconds doesn't close what a person opened.
    """
    opened = set(opened)
    parts: list[Widget] = []
    for section in view.sections:
        parts.append(Selectable(rv.heading(section, unicode=True), classes="report-part"))
        parts += _items(section.shown(include_ok=False))
        fine = section.fine
        if fine:
            fold = Collapsible(
                *_items(fine),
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
    ReportView .spaced { margin-top: 1; }
    ReportView Collapsible { border: none; padding: 0; margin: 0 0 0 2; background: transparent; }
    ReportView Collapsible > Contents { padding: 0; }
    """
    BINDINGS = [Binding("ctrl+c", "copy_selection", "Copy selected text", show=False)]

    def __init__(self, placeholder: str = "Reading...", summary_id: str | None = None, **kwargs):
        super().__init__(**kwargs)
        self._placeholder = placeholder
        self._summary_id = summary_id
        self._shown: tuple | None = None

    def compose(self) -> ComposeResult:
        yield Selectable(self._placeholder, id=self._summary_id, classes="report-summary")
        yield Vertical(classes="report-body")

    def action_copy_selection(self) -> None:
        text = self.screen.get_selected_text()
        if not text:
            # Nothing selected: ctrl+c goes on to the app, as everywhere else.
            raise SkipAction()
        copy_text(self, text, "the selected text")

    async def show(self, view: rv.View, after: Iterable = ()) -> None:
        """Show a view. `after` is more Rich renderables, each in its own block at the end.

        The same view again changes nothing, and folds a person opened stay open.
        """
        after = list(after)
        if self._shown is not None and self._shown == (view, after):
            return
        self._shown = (view, after)
        opened = [fold.name for fold in self.query(Collapsible) if not fold.collapsed]
        self.query_one(".report-summary", Selectable).update(Group(*rv.summary(view)))
        parts = section_widgets(view, opened)
        parts += [Selectable(part, classes="report-part") for part in after]
        await self._replace(parts)

    async def message(self, text: str) -> None:
        """Only a line of text, like "Nothing to show", in place of a report."""
        self._shown = None
        self.query_one(".report-summary", Selectable).update(Text(text))
        await self._replace([])

    async def _replace(self, parts: list[Widget]) -> None:
        body = self.query_one(".report-body", Vertical)
        # A finding that had focus goes with the old widgets, so its place is kept.
        focused = self.screen.focused
        place = None
        if isinstance(focused, ReportItem) and focused in body.query(ReportItem):
            place = (focused.item.title, list(body.query(ReportItem)).index(focused))
        await body.remove_children()
        await body.mount_all(parts)
        if place is not None:
            self._refocus(*place)

    def _refocus(self, title: str, index: int) -> None:
        items = [item for item in self.query(ReportItem) if item.display]
        if not items:
            return
        same = [item for item in items if item.item.title == title]
        (same or [items[min(index, len(items) - 1)]])[0].focus(scroll_visible=False)
