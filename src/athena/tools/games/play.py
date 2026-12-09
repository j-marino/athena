"""Playing a level: your own terminal, connected to a shell in the sandbox.

The shell gets a private terminal, and this passes keys and output between it and yours. That's why
something running in the lab can't type into your real terminal. A prompt hook in the lab tells
Athena when a command has run, over two pipes, and only a short list of requests is understood.
Commands you run are kept in memory for this play's explanation, and never saved.
"""

import fcntl
import os
import pty
import select
import shlex
import signal
import struct
import sys
import termios
import tty
from dataclasses import dataclass, field
from pathlib import Path

from athena.core import flag_notes, sandbox
from athena.core.sanitize import sanitize
from athena.tools.games import lab, levels, progress
from athena.tools.games.levels import Level

END = "@@athena-end@@"
MAX_LINE = 4096
MAX_REPLY = 16 * 1024
MAX_COMMANDS = 200
SHOWN_COMMANDS = 8
_RC = r"""
ulimit -c 0 -f 262144 2>/dev/null
unset HISTFILE
HISTCONTROL=
HISTSIZE=1000
exec 8<>{control}/in 9<>{control}/out
_game_send() {{
  printf '%s\n' "$*" >&8
  local line
  while IFS= read -r line <&9; do
    [[ $line == "{end}" ]] && break
    printf '%s\n' "$line"
  done
}}
_game_after() {{
  local code=$? line
  line=$(HISTTIMEFORMAT='' builtin history 1)
  _game_send "ran $line"
  return $code
}}
game() {{
  case "$1" in
    quit) exit 0 ;;
    next) _game_send "game next"; exit 0 ;;
    reset) _game_send "game reset"; cd {workdir} 2>/dev/null ;;
    *) _game_send "game $*" ;;
  esac
}}
_game_branch() {{
  local branch
  branch=$(git symbolic-ref --quiet --short HEAD 2>/dev/null) && printf ' (%s)' "$branch"
}}
PROMPT_COMMAND=_game_after
PS1={prompt}
"""


@dataclass
class Play:
    """One sitting at a level, and how it answers what the lab asks."""

    level: Level
    root: Path | None = None
    hints_used: int = 0
    solved_now: bool = False
    wants_next: bool = False
    commands: list[str] = field(default_factory=list)
    _last_number: str = ""

    def handle(self, line: str) -> str:
        """Answer one request. Anything not on this short list is ignored."""
        verb, _, rest = line.strip().partition(" ")
        if verb == "ran":
            return self._ran(rest)
        if verb == "game":
            return self._game(rest.strip())
        return ""

    def _ran(self, rest: str) -> str:
        number, _, command = rest.strip().partition(" ")
        if not number.isdecimal() or number == self._last_number:
            return ""
        self._last_number = number
        command = command.strip()
        if command and not command.startswith("game") and len(self.commands) < MAX_COMMANDS:
            self.commands.append(command)
        return self._check_for_solved()

    def _check_for_solved(self) -> str:
        if self.solved_now or not lab.solved(self.level, self.root):
            return ""
        self.solved_now = True
        progress.mark_solved(self.level.id, self.level.revision, self.hints_used)
        return solved_text(self.level, self.commands)

    def _game(self, request: str) -> str:
        verb, _, _value = request.partition(" ")
        level = self.level
        if verb == "goal":
            return level.goal
        if verb == "brief":
            return f"{level.goal}\n\n{level.brief}".strip()
        if verb == "hint":
            if not level.hints:
                return "This level has no hints."
            step = min(self.hints_used, len(level.hints) - 1)
            self.hints_used = min(self.hints_used + 1, len(level.hints))
            more = " Type 'game hint' again for more." if self.hints_used < len(level.hints) else ""
            return f"Hint {step + 1} of {len(level.hints)}: {level.hints[step]}{more}"
        if verb == "check":
            return self._check_text()
        if verb == "solution":
            return solution_text(level)
        if verb == "reset":
            lab.clear(level, self.root)
            lab.build(level, self.root)
            self.commands.clear()
            self.solved_now = False
            return "Started this level again."
        if verb == "next":
            self.wants_next = True
            return ""
        return (
            "Try: game goal, game brief, game hint, game check, game solution, game reset, "
            "game next, game quit."
        )

    def _check_text(self) -> str:
        if lab.solved(self.level, self.root):
            return self._check_for_solved() or "This level is solved. 'game next' moves on."
        return lab.near_miss(self.level, self.root) or "Not yet. 'game hint' can help."


def solution_text(level: Level) -> str:
    if not level.solutions:
        return "This level has no written solution."
    lines = []
    for item in level.solutions:
        lines.append(item["why"])
        lines += [f"  $ {command}" for command in item["run"]]
    return "\n".join(lines)


def solved_text(level: Level, commands: list[str]) -> str:
    """What just happened, what the flags did, another way, and where this can bite."""
    lines = ["", f"Solved: {level.title}", ""]
    if level.what_changed:
        lines += [f"What changed: {level.what_changed}", ""]
    shown = [sanitize(command) for command in commands if command.split()[:1] != ["game"]]
    if shown:
        lines.append("What you ran:")
        seen: set = set()
        for command in shown[-SHOWN_COMMANDS:]:
            lines.append(f"  $ {command}")
            notes = flag_notes.short_line(command, seen) if flag_notes.enabled() else ""
            if notes:
                lines.append(f"      {notes}")
        lines.append("")
    typed = set(shown)
    other = next((s for s in level.solutions if not set(s["run"]) <= typed), None)
    if other:
        lines.append(f"Another way: {other['why']}")
        lines += [f"  $ {command}" for command in other["run"]]
        lines.append("")
    if level.bites:
        lines += [f"Where this bites: {level.bites}", ""]
    following = levels.next_after(level)
    lines.append(
        "'game next' moves on to the next level. 'exit' leaves."
        if following
        else "That's the last level here. 'exit' leaves."
    )
    return "\n".join(lines)


def _rc_text(level: Level) -> str:
    done, total = levels.position(level)
    workdir = f"{sandbox.LAB_DIR}/{level.cwd}" if level.cwd != "." else sandbox.LAB_DIR
    label = f"[{level.subject} {done}/{total} {level.name}]"
    prompt = shlex.quote(f"{label} \\w$(_game_branch) \\$ ")
    return _RC.format(
        control=sandbox.LAB_CONTROL_DIR,
        end=END,
        workdir=shlex.quote(workdir),
        prompt=prompt,
    )


def _prepare_control(level: Level, root: Path | None) -> Path:
    control = lab.run_dir(level, root) / "control"
    if control.exists():
        import shutil

        shutil.rmtree(control)
    control.mkdir(mode=0o700)
    os.mkfifo(control / "in", 0o600)
    os.mkfifo(control / "out", 0o600)
    (control / "rc").write_text(_rc_text(level), encoding="utf-8")
    uid, gid = os.getuid(), os.getgid()
    (control / "passwd").write_text(f"learner:x:{uid}:{gid}::/lab:/bin/bash\n", encoding="utf-8")
    (control / "group").write_text(f"learner:x:{gid}:\n", encoding="utf-8")
    return control


def _copy_size(source: int, target: int) -> None:
    try:
        size = fcntl.ioctl(source, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
        fcntl.ioctl(target, termios.TIOCSWINSZ, size)
    except OSError:
        pass


def _send(descriptor: int, text: str) -> None:
    """Reply without ever waiting. If a learner has broken their hook, that's only their game."""
    data = (
        f"{text[:MAX_REPLY]}\n{END}\n".encode("utf-8", "replace") if text else f"{END}\n".encode()
    )
    try:
        os.write(descriptor, data)
    except OSError:
        pass


def play(level: Level, root: Path | None = None) -> Play:
    """Run the level in this terminal until its shell ends. Files stay, so it can be resumed."""
    if not lab.exists(level, root):
        lab.build(level, root)
    control = _prepare_control(level, root)
    session = Play(level, root)
    workdir = f"{sandbox.LAB_DIR}/{level.cwd}" if level.cwd != "." else sandbox.LAB_DIR
    arguments = sandbox.lab_arguments(
        lab.lab_dir(level, root), control, interactive=True, workdir=workdir
    )
    command = [*arguments, "bash", "--noprofile", "--rcfile", f"{sandbox.LAB_CONTROL_DIR}/rc", "-i"]
    requests = os.open(control / "in", os.O_RDWR | os.O_NONBLOCK)
    replies = os.open(control / "out", os.O_RDWR | os.O_NONBLOCK)
    terminal = sys.stdin.fileno()
    saved = termios.tcgetattr(terminal)
    pid, master = pty.fork()
    if pid == 0:
        try:
            os.execvp(command[0], command)
        finally:
            os._exit(127)
    _copy_size(terminal, master)
    previous = signal.signal(signal.SIGWINCH, lambda *_: _copy_size(terminal, master))
    try:
        tty.setraw(terminal)
        _proxy(terminal, master, requests, replies, session)
    finally:
        termios.tcsetattr(terminal, termios.TCSADRAIN, saved)
        signal.signal(signal.SIGWINCH, previous)
        for descriptor in (requests, replies, master):
            os.close(descriptor)
        os.waitpid(pid, 0)
    return session


def _proxy(terminal: int, master: int, requests: int, replies: int, session: Play) -> None:
    buffered = b""
    watching = [terminal, master, requests]
    while True:
        try:
            ready, _, _ = select.select(watching, [], [])
        except InterruptedError:
            continue
        if master in ready:
            try:
                data = os.read(master, 65536)
            except OSError:
                return  # The shell has gone.
            if not data:
                return
            os.write(sys.stdout.fileno(), data)
        if terminal in ready:
            data = os.read(terminal, 65536)
            if not data:
                return
            os.write(master, data)
        if requests in ready:
            buffered += os.read(requests, MAX_LINE)
            *lines, buffered = buffered.split(b"\n")
            buffered = buffered[-MAX_LINE:]
            for line in lines:
                reply = session.handle(line.decode("utf-8", "replace")[:MAX_LINE])
                _send(replies, sanitize(reply))
