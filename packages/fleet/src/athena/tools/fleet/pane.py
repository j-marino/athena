"""The Your machines page: each machine on your tailnet, and what agents lately asked Athena."""

import json
import os
import subprocess

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from athena import __version__
from athena.core import git_sync
from athena.core.sanitize import sanitize
from athena.domains.fleet import judge, render, store
from athena.tools.fleet import ops
from athena.tui.pane import ToolPane
from athena.tui.report_view import ReportView
from athena.tui.widgets import ConfirmDialog

TAIL_BYTES = 16 * 1024
TAIL_LINES = 6
ERRORS = (ops.FleetError, git_sync.UnsafeRemote, OSError, subprocess.SubprocessError)


class EventTail:
    """The newest lines of the agent log, reading only what was added since last time."""

    def __init__(self) -> None:
        self._seen: tuple[int, int] | None = None  # Its inode and change time.
        self._offset = 0
        self._rest = b""
        self.lines: list[str] = []

    def update(self) -> bool:
        """Read anything new. True if there was something."""
        try:
            with ops.events_file().open("rb") as opened:
                info = os.fstat(opened.fileno())
                mark = (info.st_ino, info.st_mtime_ns)
                if mark == self._seen:
                    return False
                if self._seen is None or mark[0] != self._seen[0] or info.st_size < self._offset:
                    self._offset, self._rest = max(0, info.st_size - TAIL_BYTES), b""
                opened.seek(self._offset)
                data = self._rest + opened.read(TAIL_BYTES)
                self._offset = opened.tell()
                # More than one read's worth is left for the next time.
                self._seen = mark if self._offset >= info.st_size else (mark[0], 0)
        except OSError:
            return False
        *whole, self._rest = data.split(b"\n")
        new = [line for raw in whole if (line := self._line(raw))]
        self.lines = [*self.lines, *new][-TAIL_LINES:]
        return bool(new)

    @staticmethod
    def _line(raw: bytes) -> str:
        try:
            event = json.loads(raw)
            sent, read = int(event["emitted_bytes"]), int(event.get("source_bytes", 0))
            name = str(event["subcommand"])[:40]
        except (ValueError, KeyError, TypeError):
            return ""
        instead = f" instead of {read}" if read else ""
        return sanitize(f"{name}: {sent} bytes sent{instead}")


class FleetPane(ToolPane):
    DEFAULT_CSS = """
    FleetPane #fleet-top { height: 1fr; }
    FleetPane #fleet-left { width: 1fr; height: 1fr; }
    FleetPane #fleet-list { height: 1fr; }
    FleetPane #fleet-events { height: 8; }
    FleetPane #fleet-box { width: 2fr; height: 1fr; }
    """
    BINDINGS = [("r", "refresh_fleet", "Get check-ins"), ("f5", "reload", "Read again")]

    def __init__(self) -> None:
        super().__init__()
        self._snapshot: dict | None = None
        self._tail = EventTail()

    def compose(self) -> ComposeResult:
        with Horizontal(id="fleet-top"):
            with Vertical(id="fleet-left"):
                machines = OptionList(id="fleet-list", classes="panel", markup=False)
                machines.border_title = "Machines"
                yield machines
                events = Static("", id="fleet-events", classes="panel", markup=False)
                events.border_title = "What agents asked"
                yield events
            with VerticalScroll(id="fleet-box", classes="panel") as box:
                box.border_title = "How it's doing"
                yield ReportView(id="fleet-report", summary_id="fleet-summary")

    def on_mount(self) -> None:
        self._show_events()
        self.set_interval(1, self._watch_events)
        self.action_reload()

    def _watch_events(self) -> None:
        # Only while someone can see it. A hidden page reads nothing.
        if self.is_on_screen and self._tail.update():
            self._show_events(read=False)

    def _show_events(self, read: bool = True) -> None:
        if read:
            self._tail.update()
        text = "\n".join(self._tail.lines) or "No agent has used --format agent yet."
        self.query_one("#fleet-events", Static).update(Text(text, no_wrap=True))

    def action_reload(self) -> None:
        self._read(False)

    def action_refresh_fleet(self) -> None:
        if not store.remote():
            self.app.notify(
                "Nowhere to get check-ins from yet. Run: athena fleet publish --remote ADDRESS",
                markup=False,
            )
            return

        def answered(yes: bool | None) -> None:
            if yes:
                self._read(True)

        self.app.push_screen(
            ConfirmDialog("Get the newest check-ins from your own server, over your tailnet?"),
            answered,
        )

    @work(thread=True, exclusive=True)
    def _read(self, refresh: bool) -> None:
        try:
            snapshot = ops.snapshot(refresh)
        except ERRORS as exc:
            self.app.call_from_thread(self.app.notify, sanitize(str(exc)), markup=False)
            return
        self.app.call_from_thread(self._loaded, snapshot)

    async def _loaded(self, snapshot: dict) -> None:
        self._snapshot = snapshot
        options = self.query_one("#fleet-list", OptionList)
        at = options.highlighted
        before = options.get_option_at_index(at).id if at is not None else None
        options.clear_options()
        nodes = snapshot["nodes"]
        for node in nodes:
            up = node["online"] or node["self"]
            line = Text("● " if up else "○ ", style="green" if up else "dim", no_wrap=True)
            line.append(sanitize(node["name"]), style="")
            line.append(" (this machine)" if node["self"] else f" {sanitize(node['os'])}", "dim")
            options.add_option(Option(line, id=node["id"]))
        if nodes:
            ids = [node["id"] for node in nodes]
            options.highlighted = ids.index(before) if before in ids else 0
        else:
            options.add_option(Option("Solo mode", disabled=True))
        await self._show_report()

    @on(OptionList.OptionHighlighted, "#fleet-list")
    async def _highlighted(self) -> None:
        await self._show_report()

    async def _show_report(self) -> None:
        if self._snapshot is None:
            return
        options = self.query_one("#fleet-list", OptionList)
        at = options.highlighted
        node_id = options.get_option_at_index(at).id if at is not None else None
        report = judge.judge(self._snapshot, __version__, node_id)
        await self.query_one(ReportView).show(render.build(self._snapshot, report))
