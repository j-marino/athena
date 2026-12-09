"""The Systems page in the TUI: levels on the left, the chosen level on the right.

Building and testing run in a worker, so the page never freezes. Pictures open on a screen of their
own, because they need 80 columns and the page beside the sidebar is narrower than that. The sandbox
shell hands over the whole terminal, as a game level does, and comes back when it ends.

Everything from a build is shown with markup off, and was cleaned on its way in.
"""

import threading

from textual import on, work
from textual.app import ComposeResult, SuspendNotSupported
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Footer, OptionList, Static
from textual.widgets.option_list import Option

from athena.core.sanitize import sanitize
from athena.tools.systems import checking, levels, progress, session, visuals, workspace
from athena.tools.systems.levels import Level
from athena.tools.systems.visuals import Visual

WATCH_SECONDS = 1.0
KEYS_NOTE = (
    "c check, w watch saves, v picture, h hint, s solution, e explain, o shell, r reset, "
    "n next unsolved."
)


class PictureScreen(Screen):
    """A level's pictures, full width, one step at a time. q still quits, as everywhere."""

    DEFAULT_CSS = """
    PictureScreen #picture-scroll { height: 1fr; padding: 0 1; }
    PictureScreen #picture-keys { height: auto; padding: 0 1; }
    """
    BINDINGS = [
        Binding("right,l,space,period", "step(1)", "Next"),
        Binding("left,j,comma", "step(-1)", "Back"),
        Binding("p", "other_picture", "Other picture"),
        Binding("escape", "app.pop_screen", "Back to level"),
    ]

    def __init__(self, level: Level) -> None:
        super().__init__()
        self.level = level
        self.which = 0
        self.index = 0
        self.traces: dict[int, tuple[dict, ...]] = {}

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="picture-scroll"):
            yield Static(id="picture-text", markup=False)
        yield Static("Left and right move through the steps.", id="picture-keys", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self._draw()

    @property
    def _visual(self) -> Visual:
        return self.level.visuals[self.which]

    def _steps(self) -> tuple[dict, ...]:
        if self._visual.kind == "trace":
            return self.traces.get(self.which, ())
        return self._visual.steps

    def _draw(self) -> None:
        visual = self._visual
        if visual.kind == "trace" and self.which not in self.traces:
            self.query_one("#picture-text", Static).update(
                f"{visual.title}\n\nRunning a real program in the sandbox for this picture..."
            )
            self._load_trace(self.which, visual)
            return
        text = visuals.render(visual, self.index, self._steps())
        self.query_one("#picture-text", Static).update(sanitize(text))
        more = len(self.level.visuals)
        self.query_one("#picture-keys", Static).update(
            f"Picture {self.which + 1} of {more}. Left and right move through the steps."
        )

    @work(thread=True, exclusive=True, group="systems-trace")
    def _load_trace(self, which: int, visual: Visual) -> None:
        """A trace builds and runs a program, so it can't happen on the UI's thread."""
        subject = levels.subject_of(self.level)
        steps, why = checking.trace_steps(self.level, subject, visual)
        self.app.call_from_thread(self._trace_done, which, steps, why)

    def _trace_done(self, which: int, steps: tuple[dict, ...], why: str) -> None:
        self.traces[which] = steps
        if why:
            self.query_one("#picture-text", Static).update(sanitize(why))
        elif which == self.which:
            self._draw()

    def action_step(self, by: int) -> None:
        total = len(self._steps())
        self.index = max(0, min(self.index + by, max(total - 1, 0)))
        self._draw()

    def action_other_picture(self) -> None:
        self.which = (self.which + 1) % len(self.level.visuals)
        self.index = 0
        self._draw()


class SystemsPane(Vertical, can_focus=True):
    DEFAULT_CSS = """
    SystemsPane { height: 1fr; width: 1fr; }
    SystemsPane .panel { border: round $primary; padding: 0 1; }
    SystemsPane .panel:focus-within { border: round $accent; }
    SystemsPane #systems-list { width: 2fr; height: 1fr; }
    SystemsPane #systems-detail { width: 3fr; height: 1fr; }
    SystemsPane #systems-status { height: auto; padding: 0 1; }
    """
    BINDINGS = [
        Binding("c", "check", "Check"),
        Binding("v", "picture", "Picture"),
        Binding("h", "hint", "Hint"),
        Binding("w", "watch", "Watch", show=False),
        Binding("s", "solution", "Solution", show=False),
        Binding("e", "explain", "Explain", show=False),
        Binding("o", "shell", "Shell", show=False),
        Binding("r", "reset", "Reset", show=False),
        Binding("n", "next_unsolved", "Next", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._choices: list[str | None] = []
        self._hints_shown: dict[str, int] = {}
        self._busy = False
        self._reset_armed: str | None = None
        self._watching: str | None = None
        self._last_seen: tuple | None = None
        self._stop = threading.Event()

    def compose(self) -> ComposeResult:
        with Horizontal():
            listing = OptionList(id="systems-list", markup=False)
            listing.add_class("panel")
            listing.border_title = "Levels"
            yield listing
            scroll = VerticalScroll(id="systems-detail")
            scroll.add_class("panel")
            scroll.border_title = "Level"
            with scroll:
                yield Static(id="systems-text", markup=False)
        yield Static(KEYS_NOTE, id="systems-status", markup=False)

    def on_mount(self) -> None:
        self._fill()
        self._highlighted()
        self.set_interval(WATCH_SECONDS, self._look_for_saves)
        self._tidy()

    def on_focus(self) -> None:
        self.query_one(OptionList).focus()

    def on_unmount(self) -> None:
        self._stop.set()

    def receive(self, action: str, payload: str) -> None:
        """Systems makes no suggestions, so there's nothing to carry out."""

    @work(thread=True, exclusive=True, group="systems-tidy")
    def _tidy(self) -> None:
        workspace.remove_stale()

    def _fill(self, keep: str | None = None) -> None:
        listing = self.query_one(OptionList)
        keep = keep or self._current_id()
        # Rebuilding moves the highlight, and that must not replace what the page is showing.
        with listing.prevent(OptionList.OptionHighlighted):
            self._rebuild(listing, keep)

    def _rebuild(self, listing: OptionList, keep: str | None) -> None:
        listing.clear_options()
        self._choices = []
        done = progress.load()
        options: list[Option] = []
        for subject in levels.subjects():
            for chapter in subject.chapters:
                group = levels.in_chapter(subject.name, chapter.id)
                if not group:
                    continue
                options.append(Option(sanitize(chapter.title), disabled=True))
                self._choices.append(None)
                for level in group:
                    mark = "x" if level.id in done else " "
                    options.append(Option(f"[{mark}] {sanitize(level.title)}"))
                    self._choices.append(level.id)
        listing.add_options(options)
        wanted = keep or next((item for item in self._choices if item), None)
        if wanted in self._choices:
            listing.highlighted = self._choices.index(wanted)

    def _current_id(self) -> str | None:
        highlighted = self.query_one(OptionList).highlighted
        if highlighted is None or highlighted >= len(self._choices):
            return None
        return self._choices[highlighted]

    def _current(self) -> Level | None:
        chosen = self._current_id()
        return levels.get(chosen) if chosen else None

    def _status(self, text: str) -> None:
        self.query_one("#systems-status", Static).update(sanitize(text))

    def _show(self, text: str) -> None:
        self.query_one("#systems-text", Static).update(sanitize(text))
        self.query_one("#systems-detail", VerticalScroll).scroll_home(animate=False)

    @on(OptionList.OptionHighlighted, "#systems-list")
    def _highlighted(self) -> None:
        level = self._current()
        self._reset_armed = None
        if self._watching and (level is None or level.id != self._watching):
            self._watching = None
            self._status(KEYS_NOTE)
        if level is not None:
            self._show(session.describe(level, levels.subject_of(level)))

    @on(OptionList.OptionSelected, "#systems-list")
    def _selected(self) -> None:
        self.action_check()

    def action_check(self) -> None:
        level = self._current()
        if level is None or self._busy:
            return
        self._busy = True
        self._status(f"Checking {level.id} in the sandbox...")
        self._run_check(level)

    @work(thread=True, exclusive=True, group="systems-check")
    def _run_check(self, level: Level) -> None:
        """Compiling and testing takes seconds, so it can't happen on the UI's thread."""
        subject = levels.subject_of(level)
        try:
            result = checking.check(level, subject, stop=self._stop)
            session.record(result, level)
            text, solved = result.text(), result.solved
        except (OSError, workspace.WorkspaceError) as exc:
            text, solved = str(exc), False
        self.app.call_from_thread(self._check_done, level, text, solved)

    def _check_done(self, level: Level, text: str, solved: bool) -> None:
        self._busy = False
        if solved:
            self._status(f"Solved. Press e for what it taught, n for the next. {KEYS_NOTE}")
            self._watching = None
        elif self._watching:
            self._status("Watching for saves. Press w to stop.")
        else:
            self._status(KEYS_NOTE)
        # You may have moved on while it ran. Stay where you are, and say what happened.
        self._fill()
        if self._current_id() == level.id:
            self._show(f"{level.title}\n\n{text}")
        elif solved:
            self._status(f"Solved {level.id}.")
        else:
            self._status(f"{level.id} isn't solved yet. Go back to it to see why.")

    def action_watch(self) -> None:
        level = self._current()
        if level is None:
            return
        if self._watching:
            self._watching = None
            self._status(f"Stopped watching. {KEYS_NOTE}")
            return
        self._watching = level.id
        self._last_seen = None
        self._status("Watching for saves. Press w to stop.")

    def _look_for_saves(self) -> None:
        if self._watching and not self._busy:
            self._read_signature(self._watching)

    @work(thread=True, exclusive=True, group="systems-watch")
    def _read_signature(self, level_id: str) -> None:
        """Only names, sizes and times are read, and never what's inside your files."""
        level = levels.get(level_id)
        if level is None:
            return
        workspace.start(level, levels.subject_of(level))
        signature = workspace.changes_signature(level)
        self.app.call_from_thread(self._signature_seen, level_id, signature)

    def _signature_seen(self, level_id: str, signature: tuple) -> None:
        if self._watching != level_id or signature == self._last_seen:
            return
        first = self._last_seen is None
        self._last_seen = signature
        if not first or not self._busy:
            self.action_check()

    def action_picture(self) -> None:
        level = self._current()
        if level is None:
            return
        if not level.visuals:
            self._status("This level has no pictures.")
            return
        self.app.push_screen(PictureScreen(level))

    def action_hint(self) -> None:
        level = self._current()
        if level is None or not level.hints:
            return
        shown = min(self._hints_shown.get(level.id, 0) + 1, len(level.hints))
        self._hints_shown[level.id] = shown
        self._show(f"{level.title}\n\n{session.hint_text(level, shown)}")

    def action_solution(self) -> None:
        level = self._current()
        if level is not None:
            self._show(f"{level.title}\n\n{session.solution_text(level)}")

    def action_explain(self) -> None:
        level = self._current()
        if level is None:
            return
        if not progress.is_solved(level.id):
            self._status("Explanations are for levels you've solved. Press s for the solution.")
            return
        subject = levels.subject_of(level)
        self._show(f"{level.title}\n\n{session.explain_text(level, subject)}")

    def action_next_unsolved(self) -> None:
        done = progress.load()
        following = next((item for item in self._choices if item and item not in done), None)
        if following is None:
            self._status("You've solved them all.")
            return
        self.query_one(OptionList).highlighted = self._choices.index(following)

    def action_shell(self) -> None:
        level = self._current()
        if level is None or self._busy:
            return
        subject = levels.subject_of(level)
        why = checking.why_not(level, subject)
        if why:
            self._show(why)
            return
        try:
            with self.app.suspend():
                problem = session.open_shell(level, subject)
        except SuspendNotSupported:
            self._status(f"This terminal can't hand over. Run: athena systems shell {level.id}")
            return
        except OSError as exc:
            problem = str(exc)
        self._status(problem or "Back from the shell. Checking your code.")
        self.action_check()

    def action_reset(self) -> None:
        """Your code is the one thing here that can't come back, so this takes two presses."""
        level = self._current()
        if level is None or self._busy:
            return
        if not workspace.exists(level):
            self._status("You haven't started this level, so there's nothing to reset.")
            return
        if self._reset_armed != level.id:
            self._reset_armed = level.id
            self._status("Press r again to delete your code for this level. It can't be undone.")
            return
        self._reset_armed = None
        self._busy = True
        self._reset(level)

    @work(thread=True, exclusive=True, group="systems-check")
    def _reset(self, level: Level) -> None:
        try:
            workspace.reset(level)
            message = "Reset. It starts fresh next time."
        except (workspace.WorkspaceError, OSError) as exc:
            message = str(exc)
        self.app.call_from_thread(self._reset_done, level, message)

    def _reset_done(self, level: Level, message: str) -> None:
        self._busy = False
        self._status(message)
        self._show(session.describe(level, levels.subject_of(level)))
