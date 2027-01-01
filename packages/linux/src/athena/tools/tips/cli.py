"""Command-line interface for tips."""

import json
import time
from datetime import date
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from athena.contract import data_envelope
from athena.core.agent_options import JsonOption
from athena.core.sanitize import sanitize
from athena.domains.shell import tips

EXAMPLES = """\
Examples:
athena tips on                 explain what it keeps, ask, and start
athena tips                    what's worth knowing so far. Often nothing
athena tips quiet              keep learning, but never show a line above your prompt
athena tips data               everything it has kept, in plain text
athena tips pause 2h           record nothing for a while
athena tips wrong ID           mute a wrong tip, and keep it to report
athena tips --alternatives     different tools for jobs you do often
athena tips off --purge        stop, and delete everything

There's no AI in this, and nothing leaves your machine. It reads a terminal's commands when it
closes, keeps only shapes and counts, and deletes the commands. Your arguments are never kept."""
app = typer.Typer(invoke_without_command=True, epilog=EXAMPLES)
console = Console()
EXPLANATION = """\
Tips notices serious time saves and missed flags in your own commands.

While it's on:
- Your shell writes each command to a private file in memory ($XDG_RUNTIME_DIR). Commands that look
  like they hold a secret, or start with a space, aren't written.
- When a terminal closes, Athena keeps only shapes and counts, like: tar -x -f <arg>. Your arguments
  are never kept. Then the commands are deleted. If a terminal stays open for days, they stay in
  memory that long. On a machine with swap on disk, they could reach the disk.
- When a terminal closes, Athena also reads its aliases and the names of its functions, in memory.
  A tip is never about a name that means something else in your shell, like a grep that's really
  another tool. It keeps only the names of installed programs that were aliases or functions, and
  never what an alias does.
- At most one line appears above your first prompt of the day, and rarely. Usually nothing will.

It never reads your shell history or your commands' output, and nothing leaves your machine. It
needs the shell hook, so run 'athena assist install' again after this, and open a new terminal."""


def _shown(store) -> list:
    mutes = tips.load_mutes()
    muted = set(mutes.get("tips", []))
    found = tips.find_tips(store, level=mutes.get("level", ""))
    return [tip for tip in found if tip.id not in muted]


def _print_tips(all_of_them: bool) -> None:
    shown = _shown(tips.load_store())
    if not tips.enabled():
        console.print(Text("Tips are off. 'athena tips on' explains them, and asks first.", "dim"))
    elif tips.paused():
        console.print(
            Text("Paused: nothing is being recorded. 'athena tips resume' ends it.", "dim")
        )
    if not shown:
        console.print(Text("Nothing worth mentioning. That's the usual answer."))
        return
    for tip in shown if all_of_them else shown[:5]:
        console.print(Text(sanitize(tip.line), style="bold"))
        console.print(Text(f"  {sanitize(tip.why)}  (athena tips mute {tip.id})", style="dim"))


@app.callback()
def main(
    ctx: typer.Context,
    all_of_them: Annotated[
        bool, typer.Option("--all", help="Show every tip, not just five.")
    ] = False,
    alternatives: Annotated[
        bool,
        typer.Option(
            "--alternatives",
            help="Different tools for jobs you do often. They aren't the same, and say how.",
        ),
    ] = False,
    as_json: JsonOption = False,
) -> None:
    """See where your own commands could be shorter. Off unless you turn it on."""
    if ctx.invoked_subcommand is not None:
        return
    if as_json:
        _print_json(all_of_them, alternatives)
    elif alternatives:
        _print_alternatives()
    else:
        _print_tips(all_of_them)


def _print_json(all_of_them: bool, alternatives: bool) -> None:
    store = tips.load_store()
    if alternatives:
        rows = [{"line": item.line, "why": item.why} for item in tips.find_alternatives(store)]
    else:
        shown = _shown(store)
        rows = [
            {"id": tip.id, "line": tip.line, "why": tip.why}
            for tip in (shown if all_of_them else shown[:5])
        ]
    data = {"on": tips.enabled(), "paused": bool(tips.paused()), "tips": rows}
    console.print_json(json.dumps(data_envelope("tips", "", data)))


def _print_alternatives() -> None:
    found = tips.find_alternatives(tips.load_store())
    if not found:
        console.print(Text("No other tools to mention. They only appear for jobs you do often."))
        return
    console.print(
        Text("Different tools, with different behaviour. Not shorter ways to do the same.")
    )
    for alternative in found:
        console.print(Text(sanitize(alternative.line), style="bold"))
        console.print(Text(f"  {sanitize(alternative.why)}", style="dim"))


@app.command()
def on(yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False) -> None:
    """Explain what it keeps, ask, and start."""
    console.print(Text(EXPLANATION))
    if not yes and not typer.confirm("Turn tips on?"):
        raise typer.Exit(0)
    marker = tips.on_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()
    console.print(Text("On. Run 'athena assist install', then open a new terminal.", "green"))


@app.command()
def off(
    purge: Annotated[bool, typer.Option("--purge", help="Also delete everything learned.")] = False,
) -> None:
    """Stop learning and showing tips."""
    tips.on_marker().unlink(missing_ok=True)
    tips.next_tip_file().unlink(missing_ok=True)
    tips.pause_marker().unlink(missing_ok=True)
    if purge:
        tips.forget_all()
    console.print("Off." + (" Everything learned was deleted." if purge else ""))


@app.command()
def quiet() -> None:
    """Keep learning, but never show a line above your prompt."""
    marker = tips.quiet_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()
    tips.next_tip_file().unlink(missing_ok=True)
    console.print("No more lines above your prompt. 'athena tips' still shows them.")


@app.command()
def mute(
    tip_id: Annotated[str, typer.Argument(metavar="ID", help="The id shown on a tip.")],
) -> None:
    """Never show this tip again."""
    mutes = tips.load_mutes()
    mutes["tips"] = sorted({*mutes.get("tips", []), tip_id})
    tips.save_mutes(mutes)
    tips.next_tip_file().unlink(missing_ok=True)
    console.print("Muted.")


@app.command()
def wrong(
    tip_id: Annotated[
        str | None, typer.Argument(metavar="ID", help="The id shown on a wrong tip.")
    ] = None,
) -> None:
    """Say a tip was wrong: it's muted, and kept here so you can report it. Nothing is sent."""
    if tip_id is None:
        entries = tips.load_mutes().get("wrong", [])
        if not entries:
            console.print("No tips marked wrong.")
            return
        console.print("Tips you marked wrong. To report one, copy its line into an issue:")
        for entry in entries:
            line = sanitize(
                f"{entry.get('day', '')}  {entry.get('id', '')}  {entry.get('line', '')}"
            )
            console.print(Text(line))
        return
    tip = tips.mark_wrong(tip_id, tips.load_store(), date.today())
    console.print(Text(f"Muted {sanitize(tip_id)}, and kept it for 'athena tips wrong' to list."))
    if tip is None:
        console.print(Text("That id isn't a current tip, so only the id was kept.", "dim"))


@app.command()
def pause(
    length: Annotated[str, typer.Argument(help="How long: 30m, 2h or 3d. At most 30 days.")],
) -> None:
    """Record nothing for a while. Tips already learned stay."""
    parsed = tips.parse_length(length)
    if parsed is None:
        console.print(Text("Say how long, like 30m, 2h or 3d."))
        raise typer.Exit(2)
    until = tips.pause(parsed)
    ends = time.strftime("%a %d %b %H:%M", time.localtime(until))
    console.print(Text(f"Paused until {ends}. Nothing is recorded until then."))
    console.print(
        Text(
            "In fish, recording starts again once a terminal closes after that time.",
            style="dim",
        )
    )


@app.command()
def resume() -> None:
    """End a pause now."""
    tips.pause_marker().unlink(missing_ok=True)
    console.print("Recording again.")


@app.command()
def level(
    choice: Annotated[
        str | None,
        typer.Argument(metavar="LEVEL", help="new, regular, fluent, or auto to let Athena guess."),
    ] = None,
) -> None:
    """Say how well you know your tools, or see Athena's guess for each."""
    mutes = tips.load_mutes()
    if choice is None:
        chosen = mutes.get("level", "")
        console.print(Text(f"Level: {chosen or 'auto'}. Guessed per program from what you use:"))
        store = tips.load_store()
        programs = sorted({shape.split()[0] for shape in store["shapes"]})
        for program in programs:
            console.print(Text(f"  {sanitize(program)}: {tips.skill(store, program)}"))
        return
    if choice not in (*tips.LEVELS, "auto"):
        console.print(Text("Choose new, regular, fluent or auto."))
        raise typer.Exit(2)
    mutes["level"] = "" if choice == "auto" else choice
    tips.save_mutes(mutes)
    tips.next_tip_file().unlink(missing_ok=True)
    if choice == "auto":
        console.print("Athena will guess, per program, from what you use.")
    else:
        console.print(
            Text(f"Treated as {choice} with every program. Basic tips skip fluent users.")
        )


@app.command()
def ignore(program: Annotated[str, typer.Argument(help="A program, like ssh.")]) -> None:
    """Never record this program."""
    mutes = tips.load_mutes()
    mutes["programs"] = sorted({*mutes.get("programs", []), program})
    tips.save_mutes(mutes)
    removed = tips.forget_program(program)
    console.print(Text(f"{sanitize(program)} won't be recorded. Removed {removed} entries."))


@app.command()
def data(
    as_json: Annotated[bool, typer.Option("--json", help="Print it as JSON.")] = False,
) -> None:
    """Show everything it has kept."""
    store = tips.load_store()
    if as_json:
        typer.echo(json.dumps(store, indent=2, sort_keys=True))
        return
    console.print(Text(f"Commands seen: {store['commands']}. Kept in {tips.store_file()}"))
    for shape, weeks in sorted(store["shapes"].items()):
        console.print(Text(f"{sum(weeks.values()):6}  {sanitize(shape)}"), soft_wrap=True)
    unsure = sorted({*store.get("shadowed", {}), *store.get("unsure_alias", {})})
    if unsure:
        names = sanitize(", ".join(unsure))
        console.print(Text(f"No tips about these, since they meant something else lately: {names}"))


@app.command()
def forget(
    shape: Annotated[str | None, typer.Argument(help="One shape to delete.")] = None,
    program: Annotated[str | None, typer.Option("--program", help="Everything for one.")] = None,
    everything: Annotated[bool, typer.Option("--all", help="Everything learned.")] = False,
) -> None:
    """Delete some or all of what it has kept. Your mutes stay."""
    if everything:
        tips.forget_all()
        console.print("Deleted everything learned.")
    elif program:
        console.print(f"Removed {tips.forget_program(program)} entries.")
    elif shape:
        console.print("Removed." if tips.forget_shape(shape) else "That wasn't there.")
    else:
        console.print("Say what to forget: a shape, --program NAME, or --all.")


@app.command("session-end")
def session_end(
    pid: Annotated[str, typer.Argument(help="The shell that closed.")],
) -> None:
    """Used by the shell hook when a terminal closes. There's no need to run this yourself."""
    tips.session_end(pid)
