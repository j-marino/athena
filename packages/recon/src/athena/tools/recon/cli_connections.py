"""`athena recon connections`: what this machine talks to, grouped by program, then owner.

`--watch` re-reads every few seconds until stopped, and prints what started and stopped. It's the
only view that shows remote addresses, and it keeps them in memory only: it never saves a
snapshot, writes a setting or reaches the background job.
"""

import time
from collections.abc import Callable
from typing import Annotated

import typer
from rich.text import Text

from athena.core.agent_options import (
    AgentOptions,
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
)
from athena.core.sanitize import sanitize
from athena.domains.recon import asn, connections
from athena.tools.recon import output

WATCH_SECONDS = 5
WatchOption = Annotated[
    bool,
    typer.Option(
        "--watch",
        help="Keep checking every 5 seconds until you press Ctrl+C. It shows the addresses "
        "too, and keeps none of them.",
    ),
]


def register(app: typer.Typer) -> None:
    @app.command("connections")
    def connections_command(
        watch: WatchOption = False,
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        save_snapshot: output.SaveOption = None,
        from_snapshot: output.FromOption = None,
        brief: output.BriefOption = False,
        fmt: FormatOption = None,
        detail: DetailOption = Detail.normal,
        max_bytes: MaxBytesOption = None,
        finding: FindingOption = None,
    ) -> None:
        """What this machine talks to, grouped by program and by who owns the other end.

        Owner names come from DB-IP.com's free data, read from disk. Nothing is sent anywhere.
        A saved snapshot holds counts, programs and owners, never the addresses.
        """
        options = AgentOptions(fmt, detail, max_bytes, finding)
        if watch:
            if as_json or fmt not in (None, "text") or save_snapshot or from_snapshot:
                output.fail(
                    "--watch shows connections live and saves nothing, so it can't be used with "
                    "--json, --format, --save-snapshot or --from-snapshot.",
                    as_json,
                    2,
                )
            follow(time.sleep)
            return
        output.show(
            ("connections",),
            "connections",
            as_json,
            stable,
            save_snapshot,
            from_snapshot,
            brief=brief,
            agent=options,
        )


def _line(entry: tuple[str, str, str, str]) -> Text:
    program, owner, address, port = (sanitize(part) for part in entry)
    return Text(f"{program}: {owner}, {address} {port}")


def follow(sleep: Callable[[float], None], read: Callable[[], dict] | None = None) -> None:
    """Print the live view, then what changed after each check, until Ctrl+C."""
    read = read or (lambda: connections.collect(addresses=True))
    console = output.console
    console.print(
        Text(
            f"Watching, every {WATCH_SECONDS} seconds. It only reads, and keeps nothing: the "
            f"addresses below are never saved. {asn.CREDIT}. Ctrl+C stops.",
            style="dim",
        )
    )
    try:
        data = read()
        before = connections.live(data)
        if not (data.get("sockets") or {}).get("items") and data["sockets"].get("failure"):
            console.print(Text("Athena couldn't read connections (ss failed).", style="red"))
        for name, count, owners in connections.groups(data["sockets"].get("items") or []):
            shown = "; ".join(sorted(owners))
            console.print(Text(sanitize(f"{name}: {count} to {shown}"), style="bold"))
        for entry in before:
            console.print(_line(entry))
        while True:
            sleep(WATCH_SECONDS)
            after = connections.live(read())
            started, stopped = connections.changes(before, after)
            stamp = time.strftime("%H:%M:%S")
            for entry in started:
                console.print(Text(f"{stamp} + ", style="green") + _line(entry))
            for entry in stopped:
                console.print(Text(f"{stamp} - ", style="dim") + _line(entry))
            before = after
    except KeyboardInterrupt:
        console.print("Stopped. Nothing was kept.")
