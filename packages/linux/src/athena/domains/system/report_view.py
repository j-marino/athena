"""How a system report looks to a person: status words, section headings and wrapped details.

The overview and the system tool both use this, so a finding reads the same everywhere. Colour is
only ever extra. Every item starts with a status word, so the text still works when it's piped,
with NO_COLOR, or for someone who can't tell red from green. Away from a colour terminal it's plain
ASCII.

Everything here is built with `Text(...)`, never markup, and every string from a report goes
through `sanitize`, since network names, unit names and log lines are chosen by someone else.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from rich.console import Console, ConsoleOptions, RenderResult
from rich.text import Text

from athena.contract import Check, Finding
from athena.core import flag_notes
from athena.core.sanitize import sanitize

# Each status: the word shown, its colour, and what it means, for the key.
STATUS = {
    "urgent": ("URGENT", "bold reverse red", "act on this soon"),
    "fix": ("FIX", "bold yellow", "worth fixing"),
    "note": ("NOTE", "bold cyan", "worth knowing"),
    "unknown": ("UNKNOWN", "bold magenta", "couldn't check"),
    "ok": ("OK", "green", "fine"),
    "info": ("INFO", "bold", "measured"),
}
# The worst first. This is the order items take within a section.
ORDER = ("urgent", "fix", "note", "unknown", "ok", "info")
ATTENTION = ("urgent", "fix", "note", "unknown")
BY_SEVERITY = {"high": "urgent", "medium": "fix", "low": "note", "info": "ok"}
INDENT = 2
LABEL = 9  # The widest word, UNKNOWN, and two spaces.
BODY = INDENT + LABEL

# What each check looks at, in words a beginner knows. A check missing from here is still shown,
# just less precisely: its internal id never is.
CHECK_NAMES = {
    "activity.logs": "who tried to log in, from the system logs",
    "activity.firewall_blocks": "what your firewall turned away",
    "ssh.server": "whether an SSH server is running",
    "ssh.your_keys": "which SSH keys can log in as you",
    "ssh.settings": "how the SSH server is set up, such as password and root login",
    "ssh.other_keys": "which SSH keys can log in as other accounts",
    "ssh.sessions": "who is logged in now",
    "accounts.list": "which accounts exist",
    "accounts.sudo_self": "whether you can use sudo without a password",
    "accounts.empty_passwords": "whether any account has no password",
    "network.wifi": "the Wi-Fi network you're on",
    "ports.listening": "which ports are open",
    "bluetooth.state": "whether Bluetooth is on",
    "bluetooth.devices": "what's connected over Bluetooth",
    "security.firewall": "whether the firewall is on",
    "security.mac": "whether SELinux or AppArmor is on",
    "security.secure_boot": "whether Secure Boot is on",
    "security.disk_encryption": "whether your disk is encrypted",
    "updates.kernel": "whether a newer kernel is waiting for a restart",
    "updates.packages": "which updates are waiting",
    "updates.security": "which security updates are waiting",
    "updates.upgrades": "which ordinary updates are waiting",
    "recovery.tools": "which backup tools are set up",
    "health.memory": "how much memory is free",
    "health.pressure_cpu": "how often programs wait for the processor",
    "health.pressure_memory": "how often programs wait for memory",
    "health.pressure_io": "how often programs wait for the disk",
    "health.failed_system": "which system services failed",
    "health.failed_user": "which of your services failed",
    "health.disks": "how full your disks are",
    "improve.journal": "how much space the system logs take",
    "improve.trim": "whether your SSD is trimmed each week",
    "sys.boot.phases": "how long each stage of the boot took",
    "sys.boot.units": "which services slowed the boot",
    "bottleneck.pressure_cpu": "how often programs wait for the processor",
    "bottleneck.pressure_memory": "how often programs wait for memory",
    "bottleneck.pressure_io": "how often programs wait for the disk",
    "bottleneck.cpu_use": "what's using the processor",
    "bottleneck.disks": "how busy your disks are",
}
# Why a check didn't run, finishing "because ...".
REASONS = {
    "needs_root": "it needs root",
    "missing_program": "the program for it isn't installed",
    "not_built_yet": "Athena can't check this yet",
    "cannot_read_logs": "your account can't read the system logs",
    "firewall_not_logging": "your firewall doesn't keep a log of what it blocks",
    "timeout": "it took too long",
    "failed": "the command for it failed",
    "unreadable": "the answer couldn't be read",
    "not_in_this_kernel": "this kernel doesn't report it",
    "not_asked": "it wasn't read this time",
    "no_ssd_or_unknown": "there's no SSD, or Athena couldn't tell",
    "empty": "nothing came back",
    "slow_add_deep": "it's slow, so it only runs when you ask for a deep check",
}
# Read-only ways to check it yourself, or to make Athena able to next time.
CHECK_YOURSELF = {
    "firewall_not_logging": (
        "To have the firewall log what it blocks",
        "sudo firewall-cmd --set-log-denied=unicast",
    ),
}
CHECK_COMMANDS = {
    "bluetooth.devices": ("To see what's connected", "bluetoothctl devices Connected"),
    "security.secure_boot": ("To check it yourself", "mokutil --sb-state"),
}


@dataclass
class Step:
    """Something a person could do: a short title, the command, and what its flags mean."""

    title: str
    command: str
    notes: str = ""
    undo: str = ""


@dataclass
class Item:
    status: str
    title: str
    detail: str = ""
    steps: list[Step] = field(default_factory=list)
    # Plain sentences about what couldn't be checked for this item.
    unchecked: list[str] = field(default_factory=list)
    lessons: tuple[str, ...] = ()


def check_name(check: Check) -> str:
    return CHECK_NAMES.get(check.id, "one of the checks in this section")


def reason_text(reason: str) -> str:
    return REASONS.get(reason, "it couldn't be read")


def unchecked_sentence(check: Check) -> str:
    return f"Couldn't check {check_name(check)}, because {reason_text(check.reason)}."


def item_from_finding(finding: Finding, flags_seen: set, status: str = "") -> Item:
    """An item for a finding. `flags_seen` stops the same flag being explained twice."""
    steps = []
    for action in finding.actions:
        command = " ".join(sanitize(word) for word in action.argv)
        notes = flag_notes.short_line(command, flags_seen) if flag_notes.enabled() else ""
        undo = " ".join(sanitize(word) for word in action.undo)
        steps.append(Step(sanitize(action.title), command, sanitize(notes), undo))
    return Item(
        status or BY_SEVERITY[finding.severity],
        sanitize(finding.title),
        sanitize(finding.detail),
        steps,
        lessons=tuple(sanitize(lesson) for lesson in finding.lessons),
    )


def item_from_check(check: Check) -> Item:
    """An item for a check that didn't run, with no finding to attach it to."""
    name = check_name(check)
    item = Item(
        "unknown", name[0].upper() + name[1:], f"Not checked, because {reason_text(check.reason)}."
    )
    add_check_steps(item, check)
    return item


def add_check_steps(item: Item, check: Check) -> None:
    for step in (CHECK_YOURSELF.get(check.reason), CHECK_COMMANDS.get(check.id)):
        if step:
            item.steps.append(Step(*step))


def sort_items(items: Iterable[Item]) -> list[Item]:
    """Worst first. Python's sort is stable, so items of one status keep the report's order."""
    return sorted(items, key=lambda item: ORDER.index(item.status))


def counts(items: Iterable[Item], unchecked: int) -> dict[str, int]:
    """How many of each status. Anything that couldn't be checked is counted once per check."""
    found = dict.fromkeys(ORDER, 0)
    for item in items:
        if item.status != "unknown":
            found[item.status] += 1
    found["unknown"] = unchecked
    return found


def count_words(found: dict[str, int]) -> str:
    """Like "3 things to fix, 2 worth knowing, 9 fine, 1 couldn't check"."""
    fix = found["urgent"] + found["fix"]
    parts = [f"{fix} {'thing' if fix == 1 else 'things'} to fix" if fix else "Nothing to fix"]
    if found["urgent"]:
        parts[-1] += f" ({found['urgent']} urgent)"
    if found["note"]:
        parts.append(f"{found['note']} worth knowing")
    if found["ok"]:
        parts.append(f"{found['ok']} fine")
    if found["info"]:
        parts.append(f"{found['info']} measured")
    if found["unknown"]:
        parts.append(f"{found['unknown']} couldn't check")
    return ", ".join(parts)


def count_labels(found: dict[str, int]) -> str:
    """The same counts in the status words, short enough for a heading: "1 fix, 2 ok"."""
    return ", ".join(
        f"{found[status]} {STATUS[status][0].lower()}" for status in ORDER if found[status]
    )


class Legend:
    """The key to the status words, only for those used. A line only breaks between entries."""

    def __init__(self, statuses: Iterable[str]) -> None:
        used = set(statuses)
        self.shown = [status for status in ORDER if status in used]

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        line = Text("Key:", style="dim")
        for number, status in enumerate(self.shown):
            word, style, meaning = STATUS[status]
            entry = Text(word, style=style) + Text(f" = {meaning}", style="dim")
            comma = "," if number < len(self.shown) - 1 else ""
            entry.append(comma, style="dim")
            if line.cell_len + 1 + entry.cell_len > options.max_width and line.plain != "Key:":
                yield line
                line = Text("    ") + entry
            else:
                line = line + Text(" ") + entry
        yield line


def legend(statuses: Iterable[str]) -> Legend:
    return Legend(statuses)


def _fancy(console: Console, options: ConsoleOptions, unicode: bool | None) -> bool:
    """Box-drawing lines only on a real colour terminal. Piped or NO_COLOR, plain ASCII."""
    if unicode is not None:
        return unicode
    return console.is_terminal and not console.no_color and not options.ascii_only


class Hanging:
    """Text wrapped to the width, each line indented, with an optional label on the first line.

    Rich's own padding fills lines out with spaces. This doesn't, so piped text has no trailing
    whitespace, and wrapped lines line up under the first.
    """

    def __init__(self, body: Text, indent: int = BODY, label: Text | None = None) -> None:
        self.body, self.indent, self.label = body, indent, label

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        width = max(20, options.max_width - self.indent)
        wrapped = self.body.wrap(console, width) if self.body.plain else [Text()]
        for number, line in enumerate(wrapped):
            if number == 0 and self.label is not None:
                prefix = self.label.copy()
                prefix.pad_right(max(0, self.indent - prefix.cell_len))
            else:
                prefix = Text(" " * self.indent)
            line.rstrip()
            yield (prefix + line) if line.plain else Text(prefix.plain.rstrip(), style=prefix.style)


class Heading:
    """A section's name on a line of its own, with its counts at the right end."""

    def __init__(self, title: str, summary: str = "", unicode: bool | None = None) -> None:
        self.title, self.summary, self.unicode = title, summary, unicode

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        bar = "─" if _fancy(console, options, self.unicode) else "="
        width = options.max_width
        start = Text(bar * 2 + " ", style="cyan") + Text(self.title, style="bold cyan") + " "
        end = Text(" " + self.summary + " ", style="dim") + Text(bar * 2, style="cyan")
        fill = width - start.cell_len - end.cell_len
        if not self.summary:
            yield start + Text(bar * max(2, width - start.cell_len), style="cyan")
        elif fill >= 2:
            yield start + Text(bar * fill, style="cyan") + end
        else:
            # Too narrow for both on one line: the counts go underneath.
            yield start + Text(bar * max(2, width - start.cell_len), style="cyan")
            yield Hanging(Text(self.summary, style="dim"), INDENT)


def label_text(word: str, style: str) -> Text:
    return Text(" " * INDENT) + Text(word, style=style)


def label(status: str) -> Text:
    word, style, _meaning = STATUS[status]
    return label_text(word, style)


def render_item(item: Item, full: bool) -> Iterator:
    """One item. `full` adds its explanation and what to do. What wasn't checked always shows."""
    quiet = item.status in ("ok", "info") and not full
    yield Hanging(Text(item.title, style="dim" if quiet else "bold"), BODY, label(item.status))
    if full and item.detail:
        yield Hanging(Text(item.detail))
    for sentence in item.unchecked:
        yield Hanging(Text(sentence, style="magenta"))
    if full or item.unchecked or item.status == "unknown":
        yield from render_steps(item.steps)


def render_steps(steps: list[Step], indent: int = BODY) -> Iterator:
    """What to do, set apart from what it means: a title, then the command on its own line.

    A command that wraps carries on under its first word, not under the `$`.
    """
    for step in steps:
        pointer = Text(" " * indent + "> ", style="bold")
        yield Hanging(Text(f"{step.title}:", style="bold"), indent + 2, pointer)
        yield command(step.command, indent + 2)
        if step.notes:
            yield Hanging(Text(step.notes, style="dim"), indent + 4)
        if step.undo:
            yield Hanging(
                Text("To undo: ", style="dim") + Text(step.undo, style="cyan"), indent + 4
            )


def command(text: str, indent: int = BODY) -> Hanging:
    return Hanging(Text(text, style="cyan"), indent + 2, Text(" " * indent + "$ ", style="dim"))
