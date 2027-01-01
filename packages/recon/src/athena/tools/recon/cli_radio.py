"""`athena recon radio`: Wi-Fi and Bluetooth around you, from what this machine already heard.

`--bluetooth-scan` is the one exception to "only listens". It searches for Bluetooth devices,
which transmits, so it asks first every time, like the public lookup (decision 54). `--yes` skips
the question for that one run only. It never starts Bluetooth itself: if the service is stopped
or the radio blocked, it shows the commands to run, and waits for you.

`remember`, `devices`, `forget` and `name` are the owner's Bluetooth memory (decision 80): off
until they turn it on, kept in one file only they can read, and never where they were.
"""

import shlex
import sys
from typing import Annotated

import typer
from rich.text import Text

from athena import contract
from athena.core.agent_options import (
    AgentOptions,
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
)
from athena.tools.recon import output

NamesOption = Annotated[
    bool,
    typer.Option(
        "--names",
        help="Also show nearby network and device names, this once. They're never kept.",
    ),
]
ScanOption = Annotated[
    bool,
    typer.Option(
        "--bluetooth-scan",
        help="Search for Bluetooth devices now. It transmits, so Athena asks first, every time.",
    ),
]
SecondsOption = Annotated[
    int,
    typer.Option(
        "--seconds",
        min=3,
        max=60,
        help="How long the Bluetooth search lasts. Try 30 if your phone doesn't show.",
    ),
]
YesOption = Annotated[
    bool,
    typer.Option(
        "--yes",
        "-y",
        help="With --bluetooth-scan, don't ask first, for this run only. It still transmits.",
    ),
]
NO_TERMINAL = (
    "Not searched: a Bluetooth search transmits, so Athena asks first, and there's no terminal "
    "to ask on. Run it in a terminal, or add --yes to agree for this one run."
)


def terminal() -> bool:
    return sys.stdin.isatty()


def _say(text: str, style: str = "") -> None:
    output.err_console.print(Text(text, style=style))


def _put_back(keys: list[str]) -> None:
    from athena.domains.recon import radio

    for key in keys:
        action = radio.RESTORE[key]
        _say(f"  {shlex.join(action.argv)}", "green")


def bluetooth_scan(seconds: int, names: bool, yes: bool, as_json: bool) -> dict:
    """Ask, guide the person through starting Bluetooth, search, and say how to put it back."""
    from athena.tools.recon import bluetooth_memory as memory
    from athena.tools.recon import bluetooth_scan as bt

    remember = memory.enabled()
    before = bt.read_state()
    why_not = bt.cannot(before)
    if why_not:
        output.fail(f"{why_not} Nothing was sent.", as_json)
    asking = not yes
    if asking and not terminal():
        output.fail(NO_TERMINAL, as_json, contract.EXIT_USAGE)
    _say(bt.describe(seconds, remember=remember))
    steps = bt.first_steps(before)
    if steps:
        _say("First, run these yourself in another terminal. Athena never uses sudo:")
        for step in steps:
            _say(f"  {shlex.join(step.argv)}", "green")
            _say(f"    {step.why}", "dim")
        if not asking:
            output.fail("Run those first, then try again. Nothing was sent.", as_json)
    if asking:
        question = f"Search for {seconds} seconds now?"
        if steps:
            question = f"Once you've run those, search for {seconds} seconds?"
        if not typer.confirm(question, default=False, err=True):
            output.fail("Nothing was sent.", as_json)
    ready = bt.read_state()
    still = bt.cannot(ready) or "; ".join(
        f"{shlex.join(step.argv)} hasn't been run yet" for step in bt.first_steps(ready)
    )
    if still:
        _say("Bluetooth still isn't ready, so Athena didn't search.", "red")
        keys = bt.restore(before, ready)
        if keys:
            _say("To put it back as it was:")
            _put_back(keys)
        output.fail(f"{still}. Nothing was sent.", as_json)
    _say(
        f"Searching for {seconds} seconds. Ctrl-C stops it. Looking for your phone? Open its "
        "Bluetooth settings now, and keep them open until this ends.",
        "dim",
    )
    try:
        found = bt.scan(seconds, names, remember=remember)
    except KeyboardInterrupt:
        _say("Stopped. The search was ended.", "yellow")
        keys = bt.restore(before, bt.read_state())
        if keys:
            _say("To put Bluetooth back as it was:")
            _put_back(keys)
        raise typer.Exit(130) from None
    found = memory.add_to_result(found)
    found["restore"] = bt.restore(before, bt.read_state())
    return found


def _memory_commands(radio_app: typer.Typer) -> None:
    @radio_app.command()
    def remember(
        state: Annotated[str, typer.Argument(help="on or off.", metavar="on|off")],
    ) -> None:
        """Turn on or off remembering Bluetooth devices between searches. Off unless you turn it on.

        When on, each search adds what it heard to ~/.local/share/athena/recon/bluetooth.json,
        readable by you only: each device's address, name if it sent one, kind, maker, when it
        was first and last seen, and its strongest signal. Never where you were.
        """
        from athena.tools.recon import bluetooth_memory as memory

        if state not in ("on", "off"):
            output.fail("Say on or off, like: athena recon radio remember on", False, 2)
        if not memory.set_enabled(state == "on"):
            output.fail("Athena couldn't save the setting, so nothing changed.", False)
        if state == "on":
            _say(
                "Remembering is on. Each Bluetooth search you run now adds what it heard to "
                f"{memory.path()}, readable by you only. It keeps addresses, names, kinds and "
                "when each was seen, never where you were. Phones change their address every "
                "15 minutes or so, so one phone may show as several devices. Turn it off with "
                "athena recon radio remember off."
            )
        else:
            kept = memory.path().exists()
            _say(
                "Remembering is off. Searches won't add anything now."
                + (
                    " What's already kept stays until you run athena recon radio forget --all."
                    if kept
                    else ""
                )
            )

    @radio_app.command()
    def devices(as_json: output.JsonOption = False) -> None:
        """List the Bluetooth devices in your memory, most often seen first."""
        import json

        from athena.domains.recon import bluetooth, radio, render
        from athena.tools.recon import bluetooth_memory as memory

        summary = bluetooth.summary(memory.load())
        if as_json:
            typer.echo(json.dumps({"schema": contract.SCHEMA, "memory": summary}, indent=1))
            return
        if not summary["devices"]:
            state = "on" if memory.enabled() else "off"
            _say(
                f"Your Bluetooth memory is empty. Remembering is {state}. "
                + (
                    "Run athena recon radio --bluetooth-scan to add a search."
                    if state == "on"
                    else "Turn it on with athena recon radio remember on, then search."
                )
            )
            return
        finding = radio.memory_finding(summary)
        for part in render.renderables({"radio": ([finding], [])}, details=True):
            output.console.print(part)

    @radio_app.command()
    def forget(
        device: Annotated[
            str, typer.Argument(help="A device's id, like d3, or its address.", show_default=False)
        ] = "",
        everything: Annotated[
            bool, typer.Option("--all", help="Forget every device, and delete the file.")
        ] = False,
    ) -> None:
        """Forget one Bluetooth device from your memory, or all of them with --all."""
        from athena.tools.recon import bluetooth_memory as memory

        if bool(device) == everything:
            output.fail("Give one device's id or address, or --all.", False, 2)
        try:
            count = memory.forget(device, everything)
        except OSError as exc:
            output.fail(f"Couldn't change the memory: {exc.strerror}.", False)
        if everything:
            _say(f"Forgot {count} device{'s' if count != 1 else ''}, and deleted the file.")
        elif count:
            _say(f"Forgot {device}.")
        else:
            output.fail(
                f"{device} isn't in your memory. athena recon radio devices lists them.", False
            )

    @radio_app.command()
    def name(
        device: Annotated[str, typer.Argument(help="A device's id, like d3, or its address.")],
        label: Annotated[str, typer.Argument(help='Your name for it, like "My phone".')],
    ) -> None:
        """Name one of your own Bluetooth devices, so it's easy to spot in searches."""
        from athena.tools.recon import bluetooth_memory as memory

        if not label.strip():
            output.fail('Give a name, like: athena recon radio name d1 "My phone"', False, 2)
        try:
            found = memory.label(device, label)
        except OSError as exc:
            output.fail(f"Couldn't change the memory: {exc.strerror}.", False)
        if found is None:
            output.fail(
                f"{device} isn't in your memory. athena recon radio devices lists them.", False
            )
        _say(f'{found["id"]} is now "{found["label"]}".')


def register(app: typer.Typer) -> typer.Typer:
    radio_app = typer.Typer(invoke_without_command=True)

    @radio_app.callback()
    def radio(
        ctx: typer.Context,
        names: NamesOption = False,
        bluetooth_scan_: ScanOption = False,
        seconds: SecondsOption = 20,
        yes: YesOption = False,
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        save_snapshot: output.SaveOption = None,
        from_snapshot: output.FromOption = None,
        fmt: FormatOption = None,
        detail: DetailOption = Detail.normal,
        max_bytes: MaxBytesOption = None,
        finding: FindingOption = None,
    ) -> None:
        """Wi-Fi and Bluetooth around you, from what this machine already heard.

        It never asks for a new Wi-Fi scan. It searches for Bluetooth devices only with
        --bluetooth-scan, after you say yes, since a search transmits. Names of other people's
        networks and devices are left out unless you pass --names, and they're never kept,
        unless you turn on remembering Bluetooth devices (athena recon radio remember on).
        """
        if ctx.invoked_subcommand is not None:
            return
        if names and save_snapshot:
            # A snapshot is a file, and other people's names are never written down (decision 58).
            output.fail(
                "--names can't be saved. Other people's network names are shown, never kept. "
                "Save the snapshot without --names.",
                as_json,
                2,
            )
        if bluetooth_scan_ and (save_snapshot or from_snapshot):
            output.fail(
                "--bluetooth-scan can't be saved or loaded. What a search hears is shown once, "
                "never kept in a snapshot.",
                as_json,
                2,
            )
        if yes and not bluetooth_scan_:
            output.fail("--yes only goes with --bluetooth-scan.", as_json, 2)
        options: dict = {"radio": {"names": True}} if names else {}
        if bluetooth_scan_:
            found = bluetooth_scan(seconds, names, yes, as_json)
            options = {"radio": {"names": names, "scan": found}}
        output.show(
            ("radio",),
            "radio",
            as_json,
            stable,
            save_snapshot,
            from_snapshot,
            options or None,
            agent=AgentOptions(fmt, detail, max_bytes, finding),
        )

    _memory_commands(radio_app)
    app.add_typer(radio_app, name="radio")
    return radio_app
