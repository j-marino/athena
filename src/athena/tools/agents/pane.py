"""The Agent tasks page: who is doing what, what's ready, and what each agent handed over."""

from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import OptionList
from textual.widgets.option_list import Option

from athena.core import board
from athena.tui.pane import ToolPane
from athena.tui.report_view import Selectable, copy_text
from athena.tui.widgets import PromptDialog

HUB_SECONDS = 15  # How often a team's board is asked for, while this page is open.
EMPTY = (
    "No tasks for this project yet.\n\nPress a to add one, then give each agent its prompt with c. "
    "Every agent claims its own task, so no two do the same one, and hands over what it did.\n\n"
    "Agents use: athena agent task next\nThey can add tasks too, with: athena agent task add"
)
# The order they're shown in, with each one's mark and colour.
LANES = {
    "claimed": ("▶", "cyan", "Being done"),
    "blocked": ("■", "red", "Blocked"),
    "ready": ("○", "green", "Ready"),
    "waiting": ("·", "dim", "Waiting for others"),
    "done": ("✓", "dim", "Done"),
}


class Unopened(board.Board):
    """A team's board that couldn't be opened. It's empty, and every change says why."""

    def __init__(self, start: Path | None, problem: str) -> None:
        super().__init__(start)
        self.problem = problem

    def tasks(self) -> dict[str, board.Task]:
        return {}

    def _locked(self):
        raise board.BoardError(self.problem)


def _open(start: Path | None) -> board.Board:
    """The project's board. If its team's can't be opened, its own is never shown in its place."""
    try:
        return board.open_board(start)
    except board.BoardError as exc:
        return Unopened(start, str(exc))


def lane(task: board.Task, tasks: dict[str, board.Task]) -> str:
    if task.state != "open":
        return task.state
    return "waiting" if board.waits(task, tasks) else "ready"


class AgentsPane(ToolPane):
    DEFAULT_CSS = """
    AgentsPane #agents-body { height: 1fr; }
    AgentsPane #agents-list { width: 1fr; height: 1fr; text-wrap: nowrap; }
    AgentsPane #agents-list { text-overflow: ellipsis; }
    AgentsPane #agents-detail { width: 1fr; height: 1fr; }
    """
    BINDINGS = [
        ("a", "add", "Add task"),
        ("c", "copy_prompt", "Copy prompt"),
        ("n", "note", "Note"),
        ("x", "finish", "Done"),
        ("r", "release", "Release"),
        ("p", "project", "Project"),
    ]

    def __init__(self, start: Path | None = None) -> None:
        super().__init__()
        self._board = _open(start)
        known = board.boards()
        if start is None and known and self._board.project not in known:
            # Started outside any project with tasks, so show the one last worked on.
            self._board = _open(known[0])
        self._tasks: dict[str, board.Task] = {}
        self._seen = -1
        self._told = ""

    def compose(self) -> ComposeResult:
        with Horizontal(id="agents-body"):
            yield OptionList(id="agents-list", classes="panel", markup=False)
            with VerticalScroll(id="agents-detail", classes="panel") as box:
                box.border_title = "Task"
                yield Selectable(EMPTY, id="agents-text")

    def on_mount(self) -> None:
        self._reload()
        self.set_interval(1, self._watch)
        self.set_interval(HUB_SECONDS, self._ask_hub)
        self._ask_hub()

    def _watch(self) -> None:
        # Only while someone can see it. A hidden page reads nothing.
        if self.is_on_screen and self._changed() != self._seen:
            self._reload()

    def _ask_hub(self) -> None:
        """Ask a team's hub for its board, which may take a moment. Only while the page is open."""
        if isinstance(self._board, Unopened):
            self._say_once(self._board.problem)
        if self._board.shared and self.is_on_screen:
            self._from_hub(self._board)

    @work(thread=True, exclusive=True, group="hub", exit_on_error=False)
    def _from_hub(self, shared: board.Board) -> None:
        problem = ""
        try:
            shared.tasks()
        except (board.BoardError, OSError) as exc:
            problem = str(exc)
        self.app.call_from_thread(self._say_once, problem)

    def _say_once(self, problem: str) -> None:
        if problem and problem != self._told:
            self.app.notify(problem, markup=False)
        self._told = problem

    def _changed(self) -> int:
        try:
            return self._board.file.stat().st_mtime_ns
        except OSError:
            return 0

    def _reload(self, keep: str | None = None) -> None:
        self._seen = self._changed()
        keep = keep or self._current_id()
        self._tasks = self._board.known()
        lanes: dict[str, list[board.Task]] = {name: [] for name in LANES}
        for task in self._tasks.values():
            lanes[lane(task, self._tasks)].append(task)
        options = self.query_one("#agents-list", OptionList)
        rows = []
        for name, (mark, style, title) in LANES.items():
            if lanes[name]:
                heading = Text(f"{title} ({len(lanes[name])})", style=f"bold {style}")
                rows.append(Option(heading, disabled=True))
            for task in lanes[name]:
                line = Text().append(f"  {mark} {task.id} ", style=style)
                line.append(f"{task.who} " if task.who else "", style=style)
                line.append("(quiet) " if board.is_quiet(task) else "", style="yellow")
                line.append(task.title, style="dim" if name == "done" else "")
                rows.append(Option(line, id=task.id))
        options.clear_options()
        options.add_options(rows)
        options.border_title = f"{self._board.project.name}: {len(lanes['ready'])} ready"
        ids = [row.id for row in rows]
        if self._tasks:
            first = next(index for index, name in enumerate(ids) if name)
            options.highlighted = ids.index(keep) if keep in self._tasks else first
        self._show_detail()

    def _current_id(self) -> str | None:
        options = self.query_one("#agents-list", OptionList)
        if options.highlighted is None or not options.option_count:
            return None
        return options.get_option_at_index(options.highlighted).id

    def _current(self) -> board.Task | None:
        task = self._tasks.get(self._current_id() or "")
        if task is None:
            self.app.notify("No task is selected. Press a to add one.")
        return task

    @on(OptionList.OptionHighlighted, "#agents-list")
    def _show_detail(self) -> None:
        task = self._tasks.get(self._current_id() or "")
        text = EMPTY
        if task:
            text = board.as_text(task, self._tasks)
            if task.state == "open":
                text += f"\n\nTo give it to an agent, press c to copy:\n{board.prompt(task)}"
        self.query_one("#agents-text", Selectable).update(Text(text))

    def _change(self, action, *args) -> None:
        if self._board.shared:
            self._change_there(action, *args)
            return
        try:
            task = action(*args)
        except (board.BoardError, OSError) as exc:
            self.app.notify(str(exc), markup=False)
            return
        self._reload(task.id)

    @work(thread=True, group="hub-change", exit_on_error=False)
    def _change_there(self, action, *args) -> None:
        try:
            task = action(*args)
        except (board.BoardError, board.Queued, OSError) as exc:
            self.app.call_from_thread(self.app.notify, str(exc), markup=False)
            return
        self.app.call_from_thread(self._reload, task.id)

    def _edit(self, kind: str, name: str, text: str = "") -> board.Task:
        # Whoever presses a key here is a person, even in a terminal an agent's tools opened.
        return self._board.change(kind, name, text, board.PERSON)

    def _ask(self, question: str, action, *before) -> None:
        def answered(text: str | None) -> None:
            if text:
                self._change(action, *before, text)

        self.app.push_screen(PromptDialog(question), answered)

    def action_add(self) -> None:
        self._ask("What needs doing?", lambda title: self._board.add(title, who=board.PERSON))

    def action_note(self) -> None:
        if task := self._current():
            self._ask(f"Note for {task.id}:", self._edit, "note", task.id)

    def action_finish(self) -> None:
        if task := self._current():
            self._change(self._edit, "done", task.id)

    def action_release(self) -> None:
        """Put a task back, so another agent can take it."""
        if task := self._current():
            self._change(self._edit, "release", task.id)

    def action_project(self) -> None:
        """Show the next project's board."""
        known = board.boards()
        if len(known) < 2:
            self.app.notify("No other project has tasks yet.")
            return
        here = known.index(self._board.project) if self._board.project in known else -1
        self._board = _open(known[(here + 1) % len(known)])
        self._reload()
        self._ask_hub()

    def action_copy_prompt(self) -> None:
        if task := self._current():
            copy_text(self, board.prompt(task), "a prompt for your agent")
