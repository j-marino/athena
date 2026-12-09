"""The Games page in the TUI: subjects and levels on the left, the chosen level on the right.

A level is never played inside this page. Pressing Enter hands the whole terminal to the lab, and
the TUI comes back when it ends. That way vim, less and git rebase -i work as they always do, with
no terminal emulator in the middle. Building a level happens in a worker, so the UI doesn't freeze.
Suspending has to happen on the main thread.

This is a plain Textual widget that does what athena.tui.pane.ToolPane does, rather than a subclass,
so that games can ship without anything else in the TUI. See docs/plan.md, section 7.7.
"""

from collections.abc import Callable

from textual import on, work
from textual.app import ComposeResult, SuspendNotSupported
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from athena.core import sandbox
from athena.core.sanitize import sanitize
from athena.tools.games import lab, levels, netlab, play, progress
from athena.tools.games.levels import Level, LevelError


class LevelList(OptionList):
    """The list of levels. Its own Enter is named, so the footer can show it."""

    BINDINGS = [Binding("enter", "select", "Play")]


class GamesPane(Vertical, can_focus=True):
    DEFAULT_CSS = """
    GamesPane { height: 1fr; width: 1fr; }
    GamesPane .panel { border: round $primary; padding: 0 1; }
    GamesPane .panel:focus-within { border: round $accent; }
    GamesPane #games-list { width: 2fr; height: 1fr; }
    GamesPane #games-detail { width: 3fr; height: 1fr; }
    GamesPane #games-status { height: auto; padding: 0 1; }
    """
    BINDINGS = [
        Binding("r", "reset", "Reset"),
        Binding("e", "explain", "Explain"),
        Binding("s", "solution", "Solution", show=False),
        Binding("h", "hint", "Hint", show=False),
        Binding("n", "next_unsolved", "Next", show=False),
    ]

    def __init__(self, player: Callable[[Level], None] | None = None) -> None:
        super().__init__()
        self._player = player or play.play_levels
        self._hints_shown: dict[str, int] = {}
        self._choices: list[str | None] = []
        self._busy = False

    def compose(self) -> ComposeResult:
        with Horizontal():
            listing = LevelList(id="games-list", markup=False)
            listing.add_class("panel")
            listing.border_title = "Levels"
            yield listing
            scroll = VerticalScroll(id="games-detail")
            scroll.add_class("panel")
            scroll.border_title = "Level"
            with scroll:
                yield Static(id="games-text", markup=False)
        yield Static(
            "Enter plays in this terminal. h hint, s solution, n next unsolved.",
            id="games-status",
            markup=False,
        )

    def on_mount(self) -> None:
        self._fill()
        self._tidy()

    def on_focus(self) -> None:
        self.query_one(LevelList).focus()

    def receive(self, action: str, payload: str) -> None:
        """Games makes no suggestions, so there's nothing to carry out."""

    @work(thread=True, exclusive=True, group="games-tidy")
    def _tidy(self) -> None:
        """Clearing old attempts runs a sandbox, so it can't happen on the UI's thread."""
        lab.remove_stale()

    def _fill(self, keep: str | None = None) -> None:
        listing = self.query_one(LevelList)
        keep = keep or self._current_id()
        listing.clear_options()
        self._choices = []
        done = progress.load()
        options: list[Option] = []
        for subject in levels.subjects():
            group = levels.in_subject(subject.name)
            solved = sum(level.id in done for level in group)
            options.append(
                Option(f"{sanitize(subject.title)}  {solved} of {len(group)}", disabled=True)
            )
            self._choices.append(None)
            for level in group:
                options.append(Option(self._line(level, done)))
                self._choices.append(level.id)
        listing.add_options(options)
        wanted = keep or next((item for item in self._choices if item), None)
        if wanted in self._choices:
            listing.highlighted = self._choices.index(wanted)
        problems = levels.problems_with_yours()
        if problems:
            self._status(f"Skipped {len(problems)} of your levels: {sanitize(problems[0])}")

    def _line(self, level: Level, done: dict) -> str:
        mark = "x" if level.id in done else " "
        extra = "  (needs a program)" if levels.missing_programs(level) else ""
        yours = "  (yours)" if level.yours else ""
        return f"[{mark}] {sanitize(level.title)}{extra}{yours}"

    def _current_id(self) -> str | None:
        highlighted = self.query_one(LevelList).highlighted
        if highlighted is None or highlighted >= len(self._choices):
            return None
        return self._choices[highlighted]

    def _current(self) -> Level | None:
        chosen = self._current_id()
        return levels.get(chosen) if chosen else None

    def _status(self, text: str) -> None:
        self.query_one("#games-status", Static).update(text)

    def _show(self, text: str) -> None:
        self.query_one("#games-text", Static).update(sanitize(text))

    @on(OptionList.OptionHighlighted, "#games-list")
    def _highlighted(self) -> None:
        level = self._current()
        if level is not None:
            self._show(self._describe(level))

    def _describe(self, level: Level) -> str:
        parts = [level.title, "", level.goal]
        if level.brief:
            parts += ["", level.brief.strip()]
        missing = levels.missing_programs(level)
        if missing:
            parts += [
                "",
                f"It needs {', '.join(missing)}. 'athena games needs' says how to get it.",
            ]
        if level.yours:
            parts += ["", "This level is one of yours, not Athena's."]
        if progress.is_solved(level.id):
            parts += ["", "You've solved this one. Press e for what it taught."]
        elif lab.exists(level):
            parts += ["", "You've started this one, and your work is still there."]
        return "\n".join(parts)

    def _why_not(self, level: Level) -> str:
        if not sandbox.available():
            return (
                "Levels run in a sandbox, and bubblewrap isn't installed. Levels can be read here."
            )
        missing = levels.missing_programs(level)
        if missing:
            return f"This level needs {', '.join(missing)}."
        if level.backend == "netlab" and not netlab.available():
            return "This level has its own network, which this system doesn't allow in a sandbox."
        return ""

    @on(OptionList.OptionSelected, "#games-list")
    def _selected(self) -> None:
        self.action_play()

    def action_play(self) -> None:
        level = self._current()
        if level is None or self._busy:
            return
        why = self._why_not(level)
        if why:
            self._status(why)
            return
        self._busy = True
        self._status(f"Setting up {sanitize(level.title)}...")
        self._prepare(level)

    @work(thread=True, exclusive=True, group="games-play")
    def _prepare(self, level: Level) -> None:
        """Build the level in a worker, then come back to the main thread to hand over."""
        try:
            if not lab.exists(level):
                lab.build(level)
            problem = ""
        except (lab.LabError, LevelError, OSError) as exc:
            problem = str(exc)
        self.app.call_from_thread(self._hand_over, level, problem)

    def _hand_over(self, level: Level, problem: str) -> None:
        self._busy = False
        if problem:
            self._status(sanitize(problem))
            return
        try:
            with self.app.suspend():
                self._player(level)
        except SuspendNotSupported:
            self._status(f"This terminal can't hand over. Run: athena games play {level.id}")
            return
        except (lab.LabError, netlab.NetlabError, OSError) as exc:
            self._status(sanitize(str(exc)))
        else:
            self._status("Back from the level. Enter plays again.")
        self._fill(level.id)
        self._show(self._describe(level))
        self.query_one(LevelList).focus()

    def action_reset(self) -> None:
        level = self._current()
        if level is None or self._busy:
            return
        if not lab.exists(level):
            self._status("You haven't started this level, so there's nothing to reset.")
            return
        if not sandbox.available():
            self._status("Resetting needs bubblewrap, which isn't installed.")
            return
        self._busy = True
        self._reset(level)

    @work(thread=True, exclusive=True, group="games-play")
    def _reset(self, level: Level) -> None:
        try:
            lab.forget(level)
            message = "Reset. It starts fresh next time."
        except (lab.LabError, OSError) as exc:
            message = str(exc)
        self.app.call_from_thread(self._reset_done, level, message)

    def _reset_done(self, level: Level, message: str) -> None:
        self._busy = False
        self._status(sanitize(message))
        self._show(self._describe(level))

    def action_explain(self) -> None:
        level = self._current()
        if level is None:
            return
        if not progress.is_solved(level.id):
            self._status("Explanations are for levels you've solved. Press s for the solution.")
            return
        self._show(f"{level.title}\n\n{play.explain_text(level)}")

    def action_solution(self) -> None:
        level = self._current()
        if level is not None:
            self._show(f"{level.title}\n\n{play.solution_text(level)}")

    def action_hint(self) -> None:
        level = self._current()
        if level is None or not level.hints:
            return
        shown = min(self._hints_shown.get(level.id, 0) + 1, len(level.hints))
        self._hints_shown[level.id] = shown
        steps = "\n\n".join(
            f"Hint {number} of {len(level.hints)}: {text}"
            for number, text in enumerate(level.hints[:shown], 1)
        )
        self._show(f"{level.title}\n\n{steps}")

    def action_next_unsolved(self) -> None:
        done = progress.load()
        following = next((item for item in self._choices if item and item not in done), None)
        if following is None:
            self._status("You've solved them all.")
            return
        self.query_one(LevelList).highlighted = self._choices.index(following)
