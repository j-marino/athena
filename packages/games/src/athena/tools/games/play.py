"""Playing a level: your own terminal, connected to a shell in the sandbox.

The shell gets a private terminal, and this passes keys and output between it and yours. That's why
something running in the lab can't type into your real terminal. A prompt hook in the lab tells
Athena when a command has run, over two pipes, and only a short list of requests is understood.
Commands you run are kept in memory for this play's explanation, and never saved.

This also runs from inside the TUI, while it's suspended. The TUI has other threads running, so the
shell is started with subprocess rather than by forking this Python process: a fork with threads
around can hang the child, and Python warns about it. setsid gives the shell its terminal instead.
"""

import fcntl
import os
import select
import shlex
import signal
import struct
import subprocess
import sys
import termios
import threading
import tty
from dataclasses import dataclass, field
from pathlib import Path

from athena.core import flag_notes, sandbox, settings
from athena.core.sanitize import sanitize
from athena.tools.games import cluster, containers, lab, levels, netlab, progress
from athena.tools.games.escapes import EscapeFilter
from athena.tools.games.levels import Level

END = "@@athena-end@@"
# Between the blocks after solving. The lab's shell waits while Athena holds the rest of its reply,
# so Enter can show the next block. Any other key skips them and goes to the shell as typed.
PAGE = "@@athena-page@@"
PAGE_PROMPT = "(Enter: more. Any other key: skip.)"
MAX_LINE = 4096
MAX_REPLY = 16 * 1024
MAX_COMMANDS = 200
SHOWN_COMMANDS = 8
DISK_WATCH_SECONDS = 5
DETAIL_SETTING = "games_detail"
DETAILS = ("full", "goal")
NOTICE_SETTING = "games_noticed_subjects"
NOTICE = (
    "This wasn't written by Athena. It runs in the sandbox, with no network and no access to your "
    "files."
)
# Nothing the prompt does may start a process. After a fork bomb the lab can't start any until it
# ends, and a shell stuck retrying before each prompt would be slow to take even 'exit'.
RC_TEMPLATE = r"""
unset HISTFILE HISTTIMEFORMAT
HISTCONTROL=
HISTSIZE=1000
exec 8<>{control}/in 9<>{control}/out
_game_read_reply() {{
  local line
  while IFS= read -r line <&9; do
    [[ $line == "{end}" ]] && break
    printf '%s\n' "$line"
  done
}}
_game_send() {{
  printf '%s\n%s\n' "$*" "{end}" >&8
  _game_read_reply
}}
_game_find_branch() {{
  local dir=$PWD head=
  _GAME_BRANCH=
  while [[ -n $dir ]]; do
    if [[ -f $dir/.git/HEAD ]]; then
      IFS= read -r head < "$dir/.git/HEAD"
      [[ $head == "ref: refs/heads/"* ]] && _GAME_BRANCH=" (${{head#ref: refs/heads/}})"
      return
    fi
    dir=${{dir%/*}}
  done
}}
_game_after() {{
  local code=$?
  {{ printf 'ran '; builtin history 1; printf '\n%s\n' "{end}"; }} >&8
  _game_read_reply
  _game_find_branch
  return $code
}}
game() {{
  case "$1" in
    quit) exit 0 ;;
    next) _game_send "game next"; exit 0 ;;
    reset) {reset} ;;
    *) _game_send "game $*" ;;
  esac
}}
PROMPT_COMMAND=_game_after
PS1={prompt}
"""


def detail() -> str:
    """How much a level says on its own: 'full', or only the goal for people who know the basics."""
    value = settings.get(DETAIL_SETTING, DETAILS[0])
    return value if value in DETAILS else DETAILS[0]


def notice_for(level: Level) -> str:
    """Say once per subject that a level isn't Athena's. Empty if it's Athena's or already said."""
    if not level.yours:
        return ""
    seen = settings.get(NOTICE_SETTING, [])
    seen = seen if isinstance(seen, list) else []
    if level.subject in seen:
        return ""
    settings.set_value(NOTICE_SETTING, [*seen, level.subject])
    return NOTICE


@dataclass
class Play:
    """One sitting at a level, and how it answers what the lab asks."""

    level: Level
    root: Path | None = None
    hints_used: int = 0
    solved_now: bool = False
    wants_next: bool = False
    wants_restart: bool = False
    commands: list[str] = field(default_factory=list)
    channel: netlab.Channel | None = None
    given: str | None = None
    too_big: bool = False
    _last_number: str = ""
    _last_near: str = ""

    @property
    def _options(self) -> dict:
        return {"live": self.channel.call if self.channel else None, "given": self.given}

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
        return self._check_for_solved() or self._near_miss_if_new()

    def _check_for_solved(self) -> str:
        if self.solved_now or not lab.solved(self.level, self.root, **self._options):
            return ""
        self.solved_now = True
        progress.mark_solved(self.level.id, self.level.revision, self.hints_used)
        return solved_text(self.level, self.commands)

    def _near_miss_if_new(self) -> str:
        """Say what's off as soon as the state shows it, but only when that changes."""
        if self.solved_now or not self.level.feedback:
            return ""
        said = lab.near_miss(self.level, self.root, **self._options)
        if said == self._last_near:
            return ""
        self._last_near = said
        return said

    def _game(self, request: str) -> str:
        verb, _, value = request.partition(" ")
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
        if verb == "answer":
            return self._answer(value)
        if verb == "explain":
            return explain_text(level)
        if verb == "solution":
            return solution_text(level)
        if verb == "reset":
            return self._reset()
        if verb == "next":
            self.wants_next = True
            return ""
        return (
            "Try: game goal, game brief, game hint, game check, game answer VALUE, game explain, "
            "game solution, game reset, game next, game quit."
        )

    def _answer(self, value: str) -> str:
        if not value.strip():
            return "Say what you found, like: game answer 42"
        self.given = value
        if lab.solved(self.level, self.root, **self._options):
            return self._check_for_solved() or "That's right, and this level is already solved."
        said = lab.near_miss(self.level, self.root, **self._options)
        return said or level_wrong_answer(self.level)

    def _reset(self) -> str:
        if self.level.is_live:
            # This shell is running inside the lab, so the whole lab is started again from outside.
            self.wants_restart = True
            return "Starting this level again."
        lab.clear(self.level, self.root)
        lab.build(self.level, self.root)
        self.commands.clear()
        self.given = None
        self.solved_now = False
        self._last_near = ""
        return "Started this level again."

    def _check_text(self) -> str:
        failing = lab.failing(self.level, self.root, **self._options)
        if not failing:
            return self._check_for_solved() or "This level is solved. 'game next' moves on."
        if self.channel is not None and self.channel.broken:
            return "This level's helper has stopped, so it can't be checked. Try 'game reset'."
        said = lab.near_miss(self.level, self.root, **self._options)
        self._last_near = said
        total = len(self.level.checks)
        passing = total - len(failing)
        count = f"{passing} of {total} conditions are met."
        if self.level.wants_answer and self.given is None:
            count += " This level ends with 'game answer VALUE'."
        return f"{said}\n{count}" if said else f"Not yet. {count} 'game hint' can help."


def level_wrong_answer(level: Level) -> str:
    """What to say about a wrong answer. A level can say what's usually behind it."""
    return level.wrong_answer or "That's not it. 'game hint' can help."


def links_text(level: Level) -> list[str]:
    if not level.links:
        return []
    return ["To read more:", *(f"  {title}: {url}" for title, url in level.links)]


def solution_text(level: Level) -> str:
    if not level.solutions:
        return "This level has no written solution."
    lines = []
    for item in level.solutions:
        lines.append(item["why"])
        lines += [f"  $ {command}" for command in item["run"]]
    return "\n".join(lines)


def explain_text(level: Level) -> str:
    """What the level was about, for someone who has finished it or wants to read ahead."""
    lines = []
    if level.what_changed:
        lines += [f"What changed: {level.what_changed}", ""]
    if level.bites:
        lines += [f"Where this bites: {level.bites}", ""]
    if level.links:
        lines += [*links_text(level), ""]
    if level.teaches:
        lines.append(f"This covers: {', '.join(level.teaches)}")
    return "\n".join(lines).strip()


def solved_text(level: Level, commands: list[str]) -> str:
    """What just happened, what the flags did, another way, and where this can bite."""
    following = levels.next_after(level)
    moving_on = (
        "'game next' moves on to the next level. 'exit' leaves."
        if following
        else "That's the last level here. 'exit' leaves."
    )
    if detail() == "goal":
        return f"\nSolved: {level.title}\n'game explain' says more. {moving_on}"
    lines = ["", f"Solved: {level.title}", ""]
    if level.what_changed:
        lines += [f"What changed: {level.what_changed}", ""]
    lines.append(PAGE)
    shown = [sanitize(command) for command in commands if command.split()[:1] != ["game"]]
    if shown:
        lines.append("What you ran:")
        seen: set = set()
        for command in shown[-SHOWN_COMMANDS:]:
            lines.append(f"  $ {command}")
            notes = flag_notes.short_line(command, seen) if flag_notes.enabled() else ""
            if notes:
                lines.append(f"      {notes}")
        lines += ["", PAGE]
    typed = set(shown)
    other = next((s for s in level.solutions if not set(s["run"]) <= typed), None)
    if other:
        lines.append(f"Another way: {other['why']}")
        lines += [f"  $ {command}" for command in other["run"]]
        lines += ["", PAGE]
    if level.bites:
        lines += [f"Where this bites: {level.bites}", ""]
    if level.links:
        lines += [*links_text(level), ""]
    if lines[-1] == PAGE:
        lines.pop()
    lines.append(moving_on)
    return "\n".join(lines)


def rc_text(level: Level) -> str:
    done, total = levels.position(level)
    label = f"[{level.subject} {done}/{total} {level.name}]"
    prompt = shlex.quote(f"{label} \\w${{_GAME_BRANCH}} \\$ ")
    if level.is_live:
        reset = '_game_send "game reset"; exit 0'
    else:
        reset = f'_game_send "game reset"; cd {shlex.quote(level.workdir)} 2>/dev/null'
    return RC_TEMPLATE.format(
        control=sandbox.LAB_CONTROL_DIR,
        end=END,
        reset=reset,
        prompt=prompt,
    )


def _prepare_control(level: Level, root: Path | None) -> Path:
    control = netlab.prepare(lab.control_dir(level, root), level, rc_text(level))
    os.mkfifo(control / "in", 0o600)
    os.mkfifo(control / "out", 0o600)
    return control


def _copy_size(source: int, target: int) -> None:
    try:
        size = fcntl.ioctl(source, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
        fcntl.ioctl(target, termios.TIOCSWINSZ, size)
    except OSError:
        pass


def _send(descriptor: int, text: str, *, finished: bool = True) -> None:
    """Reply without ever waiting. If a learner has broken their hook, that's only their game."""
    lines = [text[:MAX_REPLY]] if text else []
    if finished:
        lines.append(END)
    if not lines:
        return
    try:
        os.write(descriptor, ("\n".join(lines) + "\n").encode("utf-8", "replace"))
    except OSError:
        pass


def _page_blocks(reply: str) -> list[str]:
    """Split a reply where it may pause. Blank edges go, so that a pause doesn't look like a gap."""
    return [block.strip("\n") for block in reply.split(f"\n{PAGE}\n")]


class _Pager:
    """The blocks of a reply still to show. While there are any, the lab's shell is waiting."""

    def __init__(self, replies: int) -> None:
        self.replies = replies
        self.blocks: list[str] = []

    def start(self, reply: str) -> None:
        self.blocks = _page_blocks(reply)
        self._show_next()

    def _show_next(self) -> None:
        block = self.blocks.pop(0)
        if self.blocks:
            _send(self.replies, f"{block}\n\n{PAGE_PROMPT}", finished=False)
        else:
            _send(self.replies, block)

    @property
    def active(self) -> bool:
        return bool(self.blocks)

    def key(self, data: bytes) -> bytes:
        """Take what was typed, and return anything that should still reach the shell."""
        if data[:1] in (b"\r", b"\n"):
            self._show_next()
            return data[1:]
        self.blocks = []
        _send(self.replies, "")
        return data


def _write_all(descriptor: int, data: bytes) -> None:
    while data:
        data = data[os.write(descriptor, data) :]


def lab_command(
    level: Level, root: Path | None, control: Path, service: containers.Service | None = None
) -> list[str]:
    """The whole command for a lab's shell, with limits around it and a terminal of its own."""
    arguments = sandbox.lab_arguments(
        lab.lab_dir(level, root),
        control,
        interactive=True,
        workdir=level.workdir,
        **lab.live_options(level, root, service),
    )
    if level.is_live:
        inner = netlab.lab_command(level)
    else:
        rc = f"{sandbox.LAB_CONTROL_DIR}/rc"
        inner = ["bash", "--noprofile", "--rcfile", rc, "-i"]
    scope = sandbox.lab_scope(**cluster.scope_options(level))
    limits = sandbox.lab_limits(**cluster.limit_options(level, bool(scope)))
    return ["setsid", "--ctty", *scope, *arguments, *limits, *inner]


def play(level: Level, root: Path | None = None) -> Play:
    """Run the level in this terminal until its shell ends. Files stay, so it can be resumed."""
    if level.backend == "read":
        return play_read(level)
    if not lab.exists(level, root):
        lab.build(level, root)
    while True:
        session = _play_once(level, root)
        if not session.wants_restart:
            return session
        lab.clear(level, root)
        lab.build(level, root)


def play_read(level: Level) -> Play:
    """A read level: some text, a question, and your answer. It runs nothing at all."""
    session = Play(level)
    print("\nType your answer. Or: hint, solution, explain, quit.")
    for number, choice in enumerate(level.choices, 1):
        print(f"  {number}. {sanitize(choice)}")
    while not session.solved_now:
        try:
            answer = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return session
        if answer in ("quit", "exit"):
            return session
        if answer in ("hint", "solution", "explain"):
            print(sanitize(session.handle(f"game {answer}")))
        elif answer:
            print(sanitize(session.handle(f"game answer {answer}")).replace(f"\n{PAGE}", ""))
    return session


def _play_once(level: Level, root: Path | None) -> Play:
    lab.touch(level, root)
    control = _prepare_control(level, root)
    session = Play(level, root)
    requests = os.open(control / "in", os.O_RDWR | os.O_NONBLOCK)
    replies = os.open(control / "out", os.O_RDWR | os.O_NONBLOCK)
    if level.is_live:
        session.channel = netlab.Channel(control)
    service = lab.start_service(level, root)
    terminal = sys.stdin.fileno()
    saved = termios.tcgetattr(terminal)
    master, child_end = os.openpty()
    process = subprocess.Popen(
        lab_command(level, root, control, service),
        stdin=child_end,
        stdout=child_end,
        stderr=child_end,
    )
    os.close(child_end)
    _copy_size(terminal, master)
    previous = signal.signal(signal.SIGWINCH, lambda *_: _copy_size(terminal, master))
    quit_watching = threading.Event()
    grown = threading.Event()
    threading.Thread(
        target=_watch_disk,
        args=(lab.lab_dir(level, root), quit_watching, grown, service),
        daemon=True,
    ).start()
    try:
        tty.setraw(terminal)
        _proxy(terminal, master, requests, replies, session, grown)
    finally:
        quit_watching.set()
        termios.tcsetattr(terminal, termios.TCSADRAIN, saved)
        signal.signal(signal.SIGWINCH, previous)
        for descriptor in (requests, replies, master):
            os.close(descriptor)
        if session.channel is not None:
            session.channel.close()
        _end(process)
        if service is not None:
            service.stop()
    return session


def _end(process: subprocess.Popen) -> None:
    """The shell gets a hangup when its terminal closes, and most end at once."""
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _watch_disk(
    folder: Path,
    quit_watching: threading.Event,
    grown: threading.Event,
    service: containers.Service | None = None,
) -> None:
    """One file is limited in size, but many files could still fill your disk."""
    while not quit_watching.wait(DISK_WATCH_SECONDS):
        if sandbox.lab_too_big(folder) or (service is not None and service.too_big()):
            grown.set()
            return


def _proxy(
    terminal: int,
    master: int,
    requests: int,
    replies: int,
    session: Play,
    grown: threading.Event,
) -> None:
    buffered = b""
    pending = ""
    watching = [terminal, master, requests]
    output = sys.stdout.fileno()
    # Only levels you added are filtered. Athena's own need nothing taken out.
    escapes = EscapeFilter() if session.level.yours else None
    pager = _Pager(replies)
    while True:
        if grown.is_set():
            session.too_big = True
            return
        try:
            ready, _, _ = select.select(watching, [], [], 1)
        except InterruptedError:
            continue
        if master in ready:
            try:
                data = os.read(master, 65536)
            except OSError:
                return  # The shell has gone.
            if not data:
                return
            _write_all(output, escapes.feed(data) if escapes else data)
        if terminal in ready:
            data = os.read(terminal, 65536)
            if not data:
                return
            if pager.active:
                data = pager.key(data)
            if data:
                _write_all(master, data)
        if requests in ready:
            buffered += os.read(requests, MAX_LINE)
            *lines, buffered = buffered.split(b"\n")
            buffered = buffered[-MAX_LINE:]
            # A request ends with its own marker, because a command can span several lines.
            for line in lines:
                text = line.decode("utf-8", "replace")
                if text != END:
                    pending = (pending + "\n" + text)[:MAX_LINE] if pending else text[:MAX_LINE]
                    continue
                reply = session.handle(pending)
                pending = ""
                pager.start(sanitize(reply))


def opening_text(level: Level, root: Path | None = None) -> list[str]:
    """What a level says on starting. The longer brief comes the first time, unless turned off."""
    lines = [f"\n{sanitize(level.title)}", sanitize(level.goal)]
    fresh = not lab.exists(level, root) and not progress.is_solved(level.id)
    if level.brief and fresh and detail() == "full":
        lines += ["", sanitize(level.brief.strip())]
    if level.backend == "netlab":
        lines += ["", "This lab's network and programs start fresh each time you enter it."]
    if level.backend == "cluster":
        lines += ["", cluster.NO_REAL_CONTAINERS, cluster.STARTING]
    if level.backend == "container":
        lines += ["", containers.WHAT_THIS_IS]
    if lab.exists(level, root) and lab.changed_since_start(level, root):
        lines += ["", "This level has changed since you started it. 'game reset' gets the new one."]
    lines += ["", "Type 'game brief' for more, 'game hint' for help, 'exit' to leave."]
    return lines


def play_levels(level: Level | None, *, keep: bool = False, root: Path | None = None) -> None:
    """Play a level, and the following ones if asked for. Shared by the CLI and the TUI."""
    while level is not None:
        why = lab.why_not(level)
        if why:
            print(why)
            return
        notice = notice_for(level)
        if notice:
            print(f"\n{notice}")
        print("\n".join(opening_text(level, root)))
        session = play(level, root)
        if session.too_big:
            print(
                "\nThis level's folder grew past 1 GB, so Athena stopped it. "
                f"'athena games reset {level.id}' clears it."
            )
            return
        if session.solved_now and not keep:
            lab.forget(level, root)
        level = levels.next_after(level) if session.wants_next else None
