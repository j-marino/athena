"""The found-USB guide screen, opened by `u` on the Recon page (docs/recon-plan.md, 4.2 and 8.3).

One step at a time: what to do, each command to copy with what it does and how to undo it, and
Athena's check of the result below. Athena never runs these commands. Keys 1 to 3 copy one, and
that's all they do. It re-reads sysfs every second while open, in a worker thread, so a stick
plugged in shows at once. Nothing stays running once the screen is closed.

The device the guide follows is fixed at step b, from what sysfs showed, and only names that pass
the patterns in `guide_checks` ever reach a command.
"""

from collections.abc import Callable
from pathlib import Path

from rich.console import Group
from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, Input, Static

from athena.core import clipboard
from athena.core.sanitize import sanitize
from athena.domains.recon import guide_checks

REFRESH_SECONDS = 1.0
_STYLES = {
    "done": "green",
    "not_yet": "yellow",
    "stop": "bold red",
    "unknown": "yellow",
    "none": "dim",
}
_WORDS = {
    "done": "Done.",
    "not_yet": "Not yet.",
    "stop": "Stop.",
    "unknown": "Athena couldn't tell.",
    "none": "",
}


class FoundGuide(ModalScreen[None]):
    """The guide. It reads sysfs, and copies commands when asked. It never runs one."""

    DEFAULT_CSS = """
    FoundGuide { align: center middle; }
    FoundGuide > Vertical {
        width: 100; max-width: 98%; height: 90%; border: round $accent; background: $surface;
        padding: 0 1;
    }
    FoundGuide #guide-body { height: 1fr; }
    FoundGuide #guide-check { height: auto; margin-top: 1; }
    FoundGuide #guide-image { display: none; }
    FoundGuide #guide-image.shown { display: block; }
    FoundGuide #guide-buttons { height: auto; }
    FoundGuide #guide-buttons Button { margin-right: 1; }
    FoundGuide .hint { color: $text-muted; height: auto; }
    """
    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("right,n", "move(1)", "Next", show=False),
        Binding("left,b", "move(-1)", "Back", show=False),
        Binding("1", "copy(0)", "Copy 1", show=False),
        Binding("2", "copy(1)", "Copy 2", show=False),
        Binding("3", "copy(2)", "Copy 3", show=False),
    ]

    def __init__(
        self,
        sys_root: Path = guide_checks.SYS_ROOT,
        copier: Callable[[str], None] | None = None,
        image: str = "found.img",
    ) -> None:
        super().__init__()
        self._sys_root = sys_root
        self._copier = copier or clipboard.copy
        self._index = 0
        self._state: dict | None = None
        self._baseline: set[str] | None = None
        self._before: list[dict] | None = None
        self._stick = ""
        self._image = image
        self._image_facts: dict | None = None
        self._commands: list[str] = []
        self.check_text = ""  # Athena's check as plain text, as last shown.

    def compose(self) -> ComposeResult:
        with Vertical() as box:
            box.border_title = "A USB stick you found"
            with VerticalScroll(id="guide-body"):
                yield Static(guide_checks.INTRO, markup=False, classes="hint")
                yield Static(guide_checks.LEFT_OPEN, markup=False, classes="hint")
                yield Static("", id="guide-step", markup=False)
                yield Static("Reading /sys...", id="guide-check", markup=False)
            yield Input(self._image, placeholder="found.img", id="guide-image")
            with Horizontal(id="guide-buttons"):
                yield Button("Back", id="guide-back")
                yield Button("Check again", id="guide-recheck")
                yield Button("Next", id="guide-next", variant="primary")
            yield Static(
                "1, 2 or 3 copies a command. Athena never runs them. Esc closes.",
                markup=False,
                classes="hint",
            )

    def on_mount(self) -> None:
        self._read()
        self.set_interval(REFRESH_SECONDS, self._read)

    @work(thread=True, exclusive=True, group="found-guide")
    def _read(self, with_image: bool = False) -> None:
        state = guide_checks.read_state(self._sys_root)
        facts = None
        if with_image:
            facts = guide_checks.image_facts(Path(self._image).expanduser())
        self.app.call_from_thread(self._update, state, facts)

    def _update(self, state: dict, facts: dict | None) -> None:
        if self._baseline is None:
            # What was plugged in when the guide opened, so a new device can be told apart.
            self._baseline = {device["name"] for device in state["devices"]}
            self._before = state["controllers"]
        if facts is not None:
            self._image_facts = facts
        self._state = state
        self._show()

    def _result(self, key: str) -> guide_checks.Result:
        assert self._state is not None
        return guide_checks.check(
            key, self._state, self._stick, self._baseline, self._image_facts, self._before
        )

    def _show(self) -> None:
        if self._state is None:
            return
        key = guide_checks.STEPS[self._index]
        if key == "b" and not self._stick:
            found = self._result("b")
            if found.stick:
                self._stick = found.stick
        device = guide_checks.stick_of(self._state, self._stick) if self._stick else None
        stick = guide_checks.with_partitions(self._state, device)
        guard = self._state["usbguard"] == "active"
        step = guide_checks.steps(stick, self._image, guard)[self._index]
        result = self._result(key)
        lines = [Text(f"{step.key}. {step.title}", style="bold"), Text(step.do), Text("")]
        self._commands = [command.text for command in step.commands]
        for number, command in enumerate(step.commands, 1):
            lines.append(Text(f"{number}  {command.text}", style="green"))
            root = " Needs root." if command.root else ""
            lines.append(Text(f"   What it does: {command.what}{root}", style="dim"))
            if command.undo:
                lines.append(Text(f"   Undo: {command.undo}", style="dim"))
        lines.append(Text(f"Athena checks: {step.checks}", style="dim"))
        self.query_one("#guide-step", Static).update(Group(*lines))
        style = _STYLES[result.status]
        shown = [Text(_WORDS[result.status], style=style)] if _WORDS[result.status] else []
        shown += [
            Text(sanitize(line), style=style if n == 0 else "")
            for n, line in enumerate(result.lines)
        ]
        if result.status == "stop":
            shown.append(Text("The guide ends here. Unplug it.", style="bold"))
        self.check_text = "\n".join(line.plain for line in shown)
        self.query_one("#guide-check", Static).update(Group(*shown))
        self.query_one("#guide-image", Input).set_class(key in "eg", "shown")
        self.query_one("#guide-back", Button).disabled = self._index == 0
        last = self._index == len(guide_checks.STEPS) - 1
        self.query_one("#guide-next", Button).disabled = last or result.status == "stop"

    def action_move(self, by: int) -> None:
        if by > 0 and self._state is not None:
            key = guide_checks.STEPS[self._index]
            if self._result(key).status == "stop":
                return
        self._index = max(0, min(len(guide_checks.STEPS) - 1, self._index + by))
        if guide_checks.STEPS[self._index] == "e":
            self._read(with_image=True)
        self._show()

    def action_copy(self, index: int) -> None:
        if index >= len(self._commands):
            return
        try:
            self._copier(self._commands[index])
        except clipboard.ClipboardError as exc:
            self.notify(str(exc), title="Couldn't copy", severity="warning")
            return
        self.notify("Copied. Athena doesn't run it: paste it into a terminal.", title="Copied")

    def action_close(self) -> None:
        self.dismiss(None)

    @on(Input.Changed, "#guide-image")
    def _image_changed(self, event: Input.Changed) -> None:
        self._image = event.value.strip() or "found.img"
        self._image_facts = None
        self._show()

    @on(Button.Pressed, "#guide-back")
    def _back(self) -> None:
        self.action_move(-1)

    @on(Button.Pressed, "#guide-next")
    def _next(self) -> None:
        self.action_move(1)

    @on(Button.Pressed, "#guide-recheck")
    def _recheck(self) -> None:
        self._read(with_image=guide_checks.STEPS[self._index] == "e")


def open_guide(page: Widget) -> None:
    copier = getattr(page.app, "_copier", None)
    page.app.push_screen(FoundGuide(copier=copier))
