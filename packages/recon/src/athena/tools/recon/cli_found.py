"""`athena recon usb found` and `usb image`: a USB stick you found (docs/recon-plan.md, 4).

`found` prints the guarded steps with Athena's check of where things stand, read from sysfs. It
never runs a step's command: each is for the person to copy, and most need root, which Athena
never holds. `image` reads a copy of the stick in the sandbox (`tools/recon/image_run.py`).
"""

from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text

from athena import __version__
from athena.contract import EXIT_USAGE, Action, Check, Report
from athena.core.agent_options import Options, shared_options
from athena.core.sanitize import sanitize
from athena.domains.recon import guide_checks, render, section
from athena.tools.recon import image_run, output

_STATUS = {
    "done": ("done", "green"),
    "not_yet": ("not yet", "yellow"),
    "stop": ("stop", "bold red"),
    "unknown": ("couldn't tell", "yellow"),
    "none": ("", "dim"),
}
StepOption = Annotated[
    str | None,
    typer.Option("--step", help="Show only this step, a to g, with Athena's check of it."),
]
DeviceOption = Annotated[
    str | None,
    typer.Option("--device", help="The stick's USB name, like 3-1, once Athena has shown it."),
]
ImageOption = Annotated[Path, typer.Option("--image", help="Where step e copies the stick to.")]


def guide_report(
    results: list[guide_checks.Result], all_steps: list[guide_checks.Step]
) -> tuple[list, list[Check]]:
    """The guide as findings and checks, for --json: each step with its commands and result."""
    findings, checks = [], []
    by_key = {step.key: step for step in all_steps}
    for result in results:
        step = by_key[result.step]
        actions = tuple(
            Action(
                f"{step.key}{number}",
                command.what,
                (command.text,),
                effect="system_change" if command.root else "read_only",
                needs_root=command.root,
                undo=(command.undo,) if command.undo else (),
            )
            for number, command in enumerate(step.commands, 1)
        )
        saw = " ".join(line.strip() for line in result.lines)
        if result.status == "stop":
            findings.append(
                section.finding(
                    "recon.usb.found_not_storage",
                    result.stick or step.key,
                    "high",
                    "likely",
                    "From the parts the device says it has, read from sysfs.",
                    guide_checks.STOP_TITLE,
                    f"Saw: {saw}\nMeans: a stick that can type or add a network card can take "
                    "over your computer as soon as it's allowed.\nDo: unplug it now. Then put "
                    "USB trust back with step f's last command.",
                )
            )
        findings.append(
            section.finding(
                "recon.usb.found_step",
                step.key,
                "info",
                "certain",
                "Read from sysfs, as you, without root.",
                f"{step.key}. {step.title}",
                f"Saw: {saw}\nMeans: Athena checks: {step.checks}\nDo: {step.do}",
                *actions,
            )
        )
        status = "ran" if result.status != "unknown" else "skipped"
        checks.append(Check(f"recon.found.{step.key}", status, saw))
    return findings, checks


def _print_step(step: guide_checks.Step, result: guide_checks.Result, detail: bool) -> None:
    word, style = _STATUS[result.status]
    heading = Text(f"{step.key}. {step.title}", style="bold")
    if word:
        heading.append(f"  {word}", style=style)
    output.console.print(heading)
    output.console.print(Text(f"   {step.do}"))
    if not detail:
        output.console.print("")
        return
    for command in step.commands:
        output.console.print(Text(f"   $ {command.text}", style="green"))
        root = " Needs root." if command.root else ""
        output.console.print(Text(f"     What it does: {command.what}{root}", style="dim"))
        if command.undo:
            output.console.print(Text(f"     Undo: {command.undo}", style="dim"))
    output.console.print(Text(f"   Athena checks: {step.checks}", style="dim"))
    for line in result.lines:
        output.console.print(Text(f"   {sanitize(line)}", style=style))
    output.console.print("")


def register(usb_app: typer.Typer) -> None:
    @usb_app.command()
    @shared_options("stable")
    def found(
        options: Options,
        step: StepOption = None,
        device: DeviceOption = None,
        image: ImageOption = Path("found.img"),
    ) -> None:
        """Steps for copying a USB stick you found, guarded. Athena checks each one itself."""
        if step is not None and (len(step) != 1 or step not in guide_checks.STEPS):
            output.fail("--step must be one letter, a to g.", options.as_json, EXIT_USAGE)
        if device is not None and not guide_checks.DEVICE.fullmatch(device):
            output.fail(
                "--device must be a USB name like 3-1, as Athena shows it.", options.as_json, 2
            )
        state = guide_checks.read_state()
        chosen = guide_checks.stick_of(state, device or "")
        stick = guide_checks.with_partitions(state, chosen)
        name = stick["name"] if stick else ""
        all_steps = guide_checks.steps(stick, str(image), state["usbguard"] == "active")
        keys = [step] if step else list(guide_checks.STEPS)
        results = []
        for key in keys:
            # Hashing a whole stick's image takes a while, so it's only read once it's wanted.
            wanted = key == "e" and (step == "e" or all(r.status == "done" for r in results))
            facts = guide_checks.image_facts(image.expanduser()) if wanted else None
            results.append(guide_checks.check(key, state, name, image=facts))
        if options.chosen != "text":
            findings, checks = guide_report(results, all_steps)
            report = Report(
                "recon",
                "usb found",
                "ok" if all(c.status == "ran" for c in checks) else "partial",
                {},
                checks=tuple(checks),
                findings=tuple(findings),
                version=__version__,
            )
            options.show(report, tuple, output.console)
            return
        if not step:
            output.console.print(Text("A USB stick you found", style="bold underline"))
            output.console.print(Text(guide_checks.INTRO))
            output.console.print(Text(guide_checks.LEFT_OPEN, style="dim"))
            output.console.print("")
        stopped = next((r for r in results if r.status == "stop"), None)
        if stopped:
            output.console.print(Text(guide_checks.STOP_TITLE, style="bold red"))
            for line in stopped.lines[1:]:
                output.console.print(Text(sanitize(line)))
            output.console.print(Text("The guide ends here.", style="bold"))
            output.console.print("")
        current = next((r.step for r in results if r.status not in ("done", "none")), "")
        by_key = {s.key: s for s in all_steps}
        for result in results:
            _print_step(by_key[result.step], result, bool(step) or result.step == current)
        if name:
            output.console.print(
                Text(
                    f"Athena is following device {name}. Check a step again with: "
                    f"athena recon usb found --device {name} --step LETTER"
                )
            )
        else:
            output.console.print(
                Text(
                    "Only the next step is shown in full. Run this again after each step, or "
                    "add --step LETTER to see any step's commands."
                )
            )

    @usb_app.command()
    @shared_options("stable")
    def image(
        options: Options,
        file: Annotated[Path, typer.Argument(help="An image of a stick, made with dd.")],
        extract: Annotated[
            bool,
            typer.Option("--extract", help="Also pull its files out, as plain data, to look at."),
        ] = False,
    ) -> None:
        """Read a stick's image in the sandbox, never mounted. Lists what's on it, and warns."""
        path = file.expanduser()
        if not path.is_file():
            output.fail(f"Can't find a file at {sanitize(str(file))}.", options.as_json, EXIT_USAGE)
        result = image_run.read(path, extract=extract)
        report = Report(
            "recon",
            "usb image",
            "ok" if all(check.status == "ran" for check in result.checks) else "partial",
            {},
            sources=tuple(result.sources),
            checks=tuple(result.checks),
            findings=tuple(result.findings),
            version=__version__,
        )
        if options.chosen != "text":
            options.show(report, tuple, output.console)
            return
        output.console.print(Text(f"Reading {sanitize(path.name)}", style="bold underline"))
        output.console.print(Text(image_run.NEVER_MOUNTED, style="dim"))
        output.console.print("")
        view = render.image_view(report)
        for part in render.rv.summary(view):
            output.console.print(part)
        for part in render.rv.body(view, details=True):
            output.console.print(part)
        output.console.print("")
        for source in result.sources:
            output.console.print(Text(sanitize(source["title"]), style="bold"))
            for line in sanitize(source["output"]).splitlines()[:40]:
                output.console.print(Text(f"  {line}"))
            if source["output"].count("\n") > 40:
                output.console.print(Text("  ... more with --json", style="dim"))
            output.console.print("")
