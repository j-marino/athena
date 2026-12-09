"""Sitting at a level in the terminal: what's shown, stepping through pictures, and a shell.

The menu here is keys only. It never runs anything a level says except in the sandbox. The shell is
for people who'd rather edit and run cargo inside the sandbox than in their own editor.
"""

import fcntl
import os
import select
import signal
import subprocess
import sys
import termios
import textwrap
import threading
import tty
from collections.abc import Callable
from pathlib import Path

from rich.console import Console
from rich.text import Text

from athena.core import sandbox
from athena.core.sanitize import sanitize
from athena.tools.systems import checking, levels, progress, toolchain, visuals, workspace
from athena.tools.systems.levels import Level, Subject
from athena.tools.systems.workspace import Place

KEYS = "c check  w watch  v picture  h hint  o shell  e explain  s solution  n next  q leave"
WATCH_SECONDS = 1.0
DISK_WATCH_SECONDS = 5
SHELL_RC = """\
PS1='{prompt} $ '
hint() {{
  local n="${{1:-1}}"
  sed -n "${{n}}p" /athena/hints 2>/dev/null || true
}}
goal() {{ cat /athena/goal; }}
export -f hint goal 2>/dev/null
echo
cat /athena/goal
echo
echo "Real cargo and rustc, in a sandbox: no network, and none of your files except this level's."
echo "'cargo test' runs the tests you can see. Type 'hint 1', 'hint 2' or 'goal'."
echo "Type 'exit' when you're done, and Athena checks your code with its own tests too."
echo
"""


def chapter_title(level: Level, subject: Subject) -> str:
    chapter = subject.chapter(level.chapter)
    return chapter.title if chapter else level.chapter


def describe(level: Level, subject: Subject, place: Place | None = None) -> str:
    """A level, for someone about to try it."""
    at, total = levels.position(level)
    lines = [
        f"{level.title}",
        f"{level.id}  ({at} of {total})   {chapter_title(level, subject)}",
        "",
        f"Goal: {level.goal}",
    ]
    if level.brief:
        lines += ["", level.brief.strip()]
    if level.book:
        lines += ["", f"In the book: {level.book}"]
    folder = workspace.work_dir(level, place)
    if workspace.exists(level, place):
        lines += ["", f"Your code: {folder}/{level.open_file}"]
    else:
        lines += ["", "Your code goes in a folder of its own when you start the level."]
    if level.visuals:
        lines += ["", f"Pictures: {len(level.visuals)}. They step through what's happening."]
    if progress.is_solved(level.id):
        lines += ["", "You've solved this one."]
    return "\n".join(lines)


def explain_text(level: Level, subject: Subject) -> str:
    lines = [f"What happened: {level.what_changed}", "", f"Where this bites: {level.bites}"]
    if level.real_world:
        lines += ["", f"In real systems: {level.real_world}"]
    if level.simplified:
        lines += ["", f"What's simplified here: {level.simplified}"]
    if level.book or level.links:
        lines += ["", "To read more:"]
        lines += [f"  {link}" for link in (level.book, *level.links) if link]
    return "\n".join(lines)


def solution_text(level: Level) -> str:
    lines: list[str] = []
    many = len(level.solutions) > 1
    for number, solution in enumerate(level.solutions, 1):
        lines.append(f"Way {number}: {solution.why}" if many else solution.why)
        for item in solution.files:
            lines += ["", f"{item.path}:", textwrap.indent(item.text.rstrip(), "  ")]
        lines.append("")
    return "\n".join(lines).rstrip()


def hint_text(level: Level, shown: int) -> str:
    shown = max(1, min(shown, len(level.hints)))
    return "\n\n".join(
        f"Hint {number} of {len(level.hints)}: {text}"
        for number, text in enumerate(level.hints[:shown], 1)
    )


def record(result: checking.Result, level: Level) -> bool:
    """Note a solved level. Returns whether it's newly solved."""
    if not result.solved:
        return False
    fresh = not progress.is_solved(level.id)
    progress.mark_solved(level.id, level.revision)
    return fresh


def _key(timeout: float | None = None) -> str:
    """One key press, in a form that's easy to compare. Arrow keys send several bytes."""
    terminal = sys.stdin.fileno()
    ready, _, _ = select.select([terminal], [], [], timeout)
    if not ready:
        return ""
    data = os.read(terminal, 8)
    if data in (b"\x1b[C", b"\x1bOC"):
        return "right"
    if data in (b"\x1b[D", b"\x1bOD"):
        return "left"
    if data in (b"\x03", b"\x04"):
        return "q"
    return data.decode("utf-8", "replace")[:1]


class _Keys:
    """Reads single keys, and puts the terminal back afterwards however this ends."""

    def __enter__(self) -> "_Keys":
        self.terminal = sys.stdin.fileno()
        self.saved = termios.tcgetattr(self.terminal)
        tty.setcbreak(self.terminal)
        return self

    def __exit__(self, *_details: object) -> None:
        termios.tcsetattr(self.terminal, termios.TCSADRAIN, self.saved)


def show(console: Console, text: str) -> None:
    console.print(Text(sanitize(text)), highlight=False, soft_wrap=True)


def step_through(
    console: Console,
    level: Level,
    subject: Subject,
    place: Place | None = None,
) -> None:
    """Move through a level's pictures, at your own pace."""
    if not level.visuals:
        show(console, "This level has no pictures.")
        return
    pictures = list(level.visuals)
    which = 0
    index = 0
    loaded: dict[int, tuple[dict, ...]] = {}
    while True:
        visual = pictures[which]
        steps = None
        if visual.kind == "trace":
            if which not in loaded:
                show(console, "Running the program behind this picture, in the sandbox...")
                found, why = checking.trace_steps(level, subject, visual, place)
                loaded[which] = found
                if why:
                    show(console, why)
            steps = loaded[which]
        console.clear()
        show(console, visuals.render(visual, index, steps))
        total = len(steps if steps is not None else visual.steps)
        more = (
            f"  ({which + 1} of {len(pictures)} pictures: p changes)" if len(pictures) > 1 else ""
        )
        show(console, f"\n← or , back   → or . or Space next   q stop{more}")
        key = _key()
        if key in ("right", ".", " ", "\n", "\r", "l"):
            if index + 1 >= total and which + 1 < len(pictures):
                which, index = which + 1, 0
            else:
                index = min(index + 1, total - 1)
        elif key in ("left", ",", "j"):
            index = max(index - 1, 0)
        elif key == "p":
            which, index = (which + 1) % len(pictures), 0
        elif key in ("q", "\x1b"):
            return


def print_all_pictures(
    console: Console, level: Level, subject: Subject, place: Place | None = None
) -> None:
    """Every step of every picture, one after another, for a file or a pipe."""
    if not level.visuals:
        show(console, "This level has no pictures.")
    for visual in level.visuals:
        steps = None
        if visual.kind == "trace":
            steps, why = checking.trace_steps(level, subject, visual, place)
            if why:
                show(console, why)
                continue
        for index in range(len(steps if steps is not None else visual.steps)):
            show(console, visuals.render(visual, index, steps))
            show(console, "")


def run_check(
    console: Console, level: Level, subject: Subject, place: Place | None = None
) -> checking.Result:
    show(console, "Checking, in the sandbox...")
    result = checking.check(level, subject, place)
    fresh = record(result, level)
    show(console, result.text())
    if fresh:
        done = len(progress.load())
        show(console, f"\n{done} of {len(levels.all_levels())} levels solved.")
    return result


def watch(console: Console, level: Level, subject: Subject, place: Place | None = None) -> None:
    """Check again each time you save. It only looks at names, sizes and times to notice that."""
    last = None
    show(console, "Watching. Save your file to check it. Press q to stop.")
    while True:
        now = workspace.changes_signature(level, place)
        if now != last:
            if last is not None:
                console.clear()
            result = run_check(console, level, subject, place)
            show(console, "\nWatching. Save your file to check it. Press q to stop.")
            last = workspace.changes_signature(level, place)
            if result.solved:
                return
        if _key(WATCH_SECONDS) in ("q", "\x1b"):
            return


def _rc_folder(level: Level, subject: Subject, build: Path) -> Path:
    """What the shell sees at /athena, read-only. Everything here is Athena's own text."""
    control = build.parent / f".{build.name}.control"
    control.mkdir(parents=True, exist_ok=True, mode=0o700)
    prompt = level.id.replace("'", "")
    (control / "rc").write_text(SHELL_RC.format(prompt=prompt), encoding="utf-8")
    (control / "goal").write_text(f"Goal: {level.goal}\n", encoding="utf-8")
    (control / "hints").write_text(
        "".join(text.replace("\n", " ") + "\n" for text in level.hints), encoding="utf-8"
    )
    (control / "passwd").write_text(
        f"learner:x:{os.getuid()}:{os.getgid()}:Learner:/lab:/bin/bash\n", encoding="utf-8"
    )
    (control / "group").write_text(f"learner:x:{os.getgid()}:\n", encoding="utf-8")
    return control


def shell_command(level: Level, subject: Subject, place: Place | None = None) -> list[str]:
    """A shell in the sandbox, with your folder writable as /lab, and the build folder beside it.

    It gets a private terminal of its own (see `open_shell`), because this sandbox leaves out
    --new-session so that the shell can use a terminal at all.
    """
    work = workspace.work_dir(level, place)
    build = workspace.build_dir(level, place)
    build.mkdir(parents=True, exist_ok=True, mode=0o700)
    control = _rc_folder(level, subject, build)
    arguments = sandbox.lab_arguments(work, control, interactive=True)
    extra = ["--bind", str(build), "/build", *toolchain.sandbox_words(subject)]
    # cargo's own folders stay out of your code, and outside the sandbox they don't exist.
    extra += ["--setenv", "CARGO_HOME", "/build/.cargo", "--setenv", "CARGO_TARGET_DIR", "/build/t"]
    # HOME is your folder here, and your shell history doesn't belong in your project.
    extra += ["--setenv", "HISTFILE", "/build/.bash_history"]
    scope = sandbox.lab_scope()
    limits = sandbox.lab_limits(memory=not scope)
    inner = ["bash", "--noprofile", "--rcfile", f"{sandbox.LAB_CONTROL_DIR}/rc", "-i"]
    return ["setsid", "--ctty", *scope, *arguments, *extra, *limits, *inner]


def _copy_size(source: int, target: int) -> None:
    try:
        size = fcntl.ioctl(source, termios.TIOCGWINSZ, b"\0" * 8)
        fcntl.ioctl(target, termios.TIOCSWINSZ, size)
    except OSError:
        pass


def open_shell(level: Level, subject: Subject, place: Place | None = None) -> str:
    """Hand this terminal to a shell in the sandbox until it ends. Returns any problem."""
    terminal = sys.stdin.fileno()
    if not os.isatty(terminal):
        return "The shell needs a real terminal."
    workspace.start(level, subject, place)
    saved = termios.tcgetattr(terminal)
    master, child_end = os.openpty()
    process = subprocess.Popen(
        shell_command(level, subject, place), stdin=child_end, stdout=child_end, stderr=child_end
    )
    os.close(child_end)
    _copy_size(terminal, master)
    previous = signal.signal(signal.SIGWINCH, lambda *_: _copy_size(terminal, master))
    grown = threading.Event()
    done = threading.Event()
    threading.Thread(target=_watch_disk, args=(level, place, grown, done), daemon=True).start()
    problem = ""
    try:
        tty.setraw(terminal)
        _proxy(terminal, master, grown)
        if grown.is_set():
            problem = "This level's folders grew past the limit, so the shell was closed."
    finally:
        done.set()
        termios.tcsetattr(terminal, termios.TCSADRAIN, saved)
        signal.signal(signal.SIGWINCH, previous)
        os.close(master)
        _end(process)
    return problem


def _end(process: subprocess.Popen) -> None:
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _watch_disk(level, place, grown: threading.Event, done: threading.Event) -> None:
    folders = (workspace.work_dir(level, place), workspace.build_dir(level, place))
    while not done.wait(DISK_WATCH_SECONDS):
        if any(sandbox.lab_too_big(folder) for folder in folders):
            grown.set()
            return


def _proxy(terminal: int, master: int, grown: threading.Event) -> None:
    output = sys.stdout.fileno()
    while not grown.is_set():
        try:
            ready, _, _ = select.select([terminal, master], [], [], 1)
        except InterruptedError:
            continue
        if master in ready:
            try:
                data = os.read(master, 65536)
            except OSError:
                return
            if not data:
                return
            while data:
                data = data[os.write(output, data) :]
        if terminal in ready:
            data = os.read(terminal, 65536)
            if not data:
                return
            os.write(master, data)


def play(
    console: Console,
    level: Level,
    subject: Subject,
    place: Place | None = None,
    choose_next: Callable[[Level], Level | None] = levels.next_after,
) -> None:
    """The menu for one level at a time, until you leave."""
    current: Level | None = level
    while current is not None:
        current = _one_level(console, current, levels.subject_of(current), place, choose_next)


def _one_level(console, level, subject, place, choose_next) -> Level | None:
    why = checking.why_not(level, subject)
    workspace.start(level, subject, place)
    hints_shown = 0
    console.clear()
    show(console, describe(level, subject, place))
    if why:
        show(console, f"\n{why}")
    show(console, f"\nOpen the file in any editor, and save to check.\n\n{KEYS}")
    with _Keys():
        while True:
            key = _key()
            if key == "q" or key == "\x1b":
                return None
            if key == "c":
                run_check(console, level, subject, place)
            elif key == "w":
                watch(console, level, subject, place)
            elif key == "v":
                step_through(console, level, subject, place)
                console.clear()
                show(console, describe(level, subject, place))
            elif key == "h":
                hints_shown += 1
                show(console, "\n" + hint_text(level, hints_shown))
            elif key == "e":
                show(console, "\n" + explain_text(level, subject))
            elif key == "s":
                show(console, "\n" + solution_text(level))
            elif key == "o":
                _shell_then_check(console, level, subject, place)
            elif key == "n":
                return choose_next(level)
            elif key == "g":
                show(console, describe(level, subject, place))
            else:
                continue
            show(console, f"\n{KEYS}")


def _shell_then_check(console, level, subject, place) -> None:
    why = checking.why_not(level, subject)
    if why:
        show(console, why)
        return
    problem = open_shell(level, subject, place)
    if problem:
        show(console, problem)
    run_check(console, level, subject, place)
