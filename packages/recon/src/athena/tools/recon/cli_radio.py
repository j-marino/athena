"""`athena recon radio`: Wi-Fi and Bluetooth around you, from what this machine already heard.

`--bluetooth-scan` is the one exception to "only listens". It searches for Bluetooth devices,
which transmits, so it asks first every time, like the public lookup (decision 54). `--yes` skips
the question for that one run only. It never starts Bluetooth itself: if the service is stopped
or the radio blocked, it shows the commands to run, and waits for you.
"""

import shlex
import sys
from typing import Annotated

import typer
from rich.text import Text

from athena import contract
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
    typer.Option("--seconds", min=3, max=30, help="How long the Bluetooth search lasts."),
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
    from athena.tools.recon import bluetooth_scan as bt

    before = bt.read_state()
    why_not = bt.cannot(before)
    if why_not:
        output.fail(f"{why_not} Nothing was sent.", as_json)
    asking = not yes
    if asking and not terminal():
        output.fail(NO_TERMINAL, as_json, contract.EXIT_USAGE)
    _say(bt.WHAT.format(seconds=seconds))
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
    _say(f"Searching for {seconds} seconds. Ctrl-C stops it.", "dim")
    try:
        found = bt.scan(seconds, names)
    except KeyboardInterrupt:
        _say("Stopped. The search was ended.", "yellow")
        keys = bt.restore(before, bt.read_state())
        if keys:
            _say("To put Bluetooth back as it was:")
            _put_back(keys)
        raise typer.Exit(130) from None
    found["restore"] = bt.restore(before, bt.read_state())
    return found


def register(app: typer.Typer) -> None:
    @app.command()
    def radio(
        names: NamesOption = False,
        bluetooth_scan_: ScanOption = False,
        seconds: SecondsOption = 10,
        yes: YesOption = False,
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        save_snapshot: output.SaveOption = None,
        from_snapshot: output.FromOption = None,
    ) -> None:
        """Wi-Fi and Bluetooth around you, from what this machine already heard.

        It never asks for a new Wi-Fi scan. It searches for Bluetooth devices only with
        --bluetooth-scan, after you say yes, since a search transmits. Names of other people's
        networks and devices are left out unless you pass --names, and they're never kept.
        """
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
                "never kept.",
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
            ("radio",), "radio", as_json, stable, save_snapshot, from_snapshot, options or None
        )
