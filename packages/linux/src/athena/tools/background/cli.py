"""Command-line interface for the optional background job."""

import json
import subprocess
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.contract import data_envelope
from athena.core import settings
from athena.core.sanitize import sanitize
from athena.domains.system import background

EXAMPLES = """\
Examples:
athena background on           explain what it does, ask, and start
athena background status       is it on, and when did it last run
athena background warnings     what it has warned about
athena background history      your boot times over time
athena background off --purge  stop, and delete what it kept

Nothing of Athena's stays running. systemd starts a small check about once an hour, and it exits."""
app = typer.Typer(no_args_is_help=True, epilog=EXAMPLES)
console = Console()
err_console = Console(stderr=True)
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
EXPLANATION = """\
This runs a small check about once an hour, starting when you log in. No Athena process stays
running between checks.

It warns you when:
- A new SSH key, or a new account, can log in
- An account is newly able to become root
- There are new failed logins, or a login works after failed tries
- Something new starts listening on the network
- You join Wi-Fi with no real encryption

A warning appears above your next terminal's first prompt. Serious ones also show as a desktop
notification, with no names in it. It can be up to about an hour late.

It also records how long each boot takes, so it can tell you if boots are getting slower.

It only reads, and never blocks or changes anything. It keeps fingerprints of SSH keys, account
names, listening port numbers and boot times, in a file only you can read. It never keeps network
names, addresses or log text, and nothing leaves your machine."""


def _systemctl(*arguments: str) -> int:
    done = subprocess.run(
        ["systemctl", "--user", *arguments], capture_output=True, text=True, check=False, timeout=30
    )
    return done.returncode


def _timer() -> str:
    return f"{background.UNIT_NAME}.timer"


@app.command()
def on(
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
) -> None:
    """Explain what it does, ask, and start it at each login."""
    if not background.have_systemd():
        err_console.print(Text("This needs systemd, which this system doesn't have.", "red"))
        raise typer.Exit(5)
    console.print(Text(EXPLANATION))
    if not yes and not typer.confirm("Turn it on?"):
        raise typer.Exit(0)
    background.write_units()
    _systemctl("daemon-reload")
    if _systemctl("enable", "--now", _timer()) != 0:
        err_console.print(Text("systemd couldn't start it. See: athena background status", "red"))
        raise typer.Exit(1)
    console.print(Text("On. Its first run just records how things are, so it won't warn.", "green"))
    console.print(
        Text("For warnings in your terminal, run 'athena assist install' once.", style="dim")
    )


@app.command()
def off(
    purge: Annotated[bool, typer.Option("--purge", help="Also delete what it kept.")] = False,
) -> None:
    """Stop it, and remove it from your login."""
    if background.have_systemd():
        _systemctl("disable", "--now", _timer())
        background.remove_units()
        _systemctl("daemon-reload")
    background.next_warning_file().unlink(missing_ok=True)
    if purge:
        background.forget()
    console.print("Off." + (" What it kept was deleted." if purge else ""))


@app.command()
def status(as_json: JsonOption = False) -> None:
    """Show whether it's on, and what it has kept."""
    enabled = background.have_systemd() and _systemctl("is-enabled", "--quiet", _timer()) == 0
    state = background.load_state()
    data = {
        "enabled": enabled,
        "boots_recorded": len(state["boots"]),
        "warnings": len(state["warnings"]),
        "has_baseline": state["baseline"] is not None,
        "kept_in": str(background.state_file()),
        "desktop_notifications": settings.get("background_notify", True) is not False,
    }
    if as_json:
        typer.echo(json.dumps(data_envelope("background", "status", data), indent=2))
        return
    console.print(f"On: {'yes' if enabled else 'no'}", markup=False)
    console.print(
        f"Boots recorded: {data['boots_recorded']}. Warnings kept: {data['warnings']}.",
        markup=False,
    )
    console.print(Text(f"Kept in {data['kept_in']}", style="dim"))


@app.command()
def notifications(
    state: Annotated[str, typer.Argument(metavar="on|off", help="Show desktop notifications.")],
) -> None:
    """Turn desktop notifications on or off. Warnings in your terminal stay."""
    if state not in ("on", "off"):
        err_console.print(Text("Say on or off.", "red"))
        raise typer.Exit(2)
    settings.set_value("background_notify", state == "on")
    console.print(f"Desktop notifications are {state}.", markup=False)


@app.command()
def warnings(
    as_json: JsonOption = False,
    clear: Annotated[bool, typer.Option("--clear", help="Forget them.")] = False,
) -> None:
    """Show what it has warned about, newest first."""
    state = background.load_state()
    if clear:
        state["warnings"] = []
        background.save_state(state)
        background.next_warning_file().unlink(missing_ok=True)
        console.print("Cleared.", markup=False)
        return
    rows = list(reversed(state["warnings"]))
    if as_json:
        typer.echo(json.dumps(data_envelope("background", "warnings", rows), indent=2))
        return
    if not rows:
        console.print("No warnings.", markup=False)
    styles = {"high": "bold red", "medium": "bold yellow", "low": "bold"}
    for row in rows:
        title = f"{sanitize(row['when'][:16].replace('T', ' '))}  {sanitize(row['title'])}"
        console.print(Text(title, style=styles.get(row["severity"], "")))
        console.print(Text(f"  {sanitize(row['detail'])}"))


def _bar(value: float, largest: float, width: int = 30) -> str:
    return "#" * max(1, round(width * value / largest)) if largest > 0 else ""


@app.command()
def history(as_json: JsonOption = False) -> None:
    """Show your boot times over time, and whether they're getting slower."""
    boots = background.load_state()["boots"]
    if as_json:
        data = {"boots": boots, "trend": background.trend(boots)}
        typer.echo(json.dumps(data_envelope("background", "history", data), indent=2))
        return
    if not boots:
        console.print(
            "Nothing recorded yet. With 'athena background on', each boot is added.", markup=False
        )
        return
    largest = max(boot["total"] for boot in boots)
    for boot in boots[-20:]:
        failed = boot.get("failed_services")
        note = f"  {failed} failed" if failed else ""
        console.print(
            Text(f"{boot['day']}  {boot['total']:5.1f} s  {_bar(boot['total'], largest)}{note}")
        )
    words = background.trend(boots)
    if words:
        console.print()
        console.print(Text(words, style="bold"))
        change = background.slowest_change(boots)
        if change:
            console.print(Text(change))
    else:
        console.print(Text("After a few more boots, this can say if they're slower.", "dim"))
