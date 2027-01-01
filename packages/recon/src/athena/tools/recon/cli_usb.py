"""`athena recon usb`: what's plugged in, and anything odd about it (phase R1).

It reads sysfs and a few fixed commands, and changes nothing. The found-stick commands (R2) join
the group this returns.
"""

import typer

from athena.core.agent_options import (
    AgentOptions,
    Detail,
    DetailOption,
    FindingOption,
    FormatOption,
    MaxBytesOption,
)
from athena.tools.recon import output


def register(app: typer.Typer) -> typer.Typer:
    """Add `usb` to recon, and return its group so the found-stick commands can join it."""
    usb_app = typer.Typer(invoke_without_command=True)

    @usb_app.callback()
    def usb(
        ctx: typer.Context,
        as_json: output.JsonOption = False,
        stable: output.StableOption = False,
        from_snapshot: output.FromOption = None,
        brief: output.BriefOption = False,
        fmt: FormatOption = None,
        detail: DetailOption = Detail.normal,
        max_bytes: MaxBytesOption = None,
        finding: FindingOption = None,
    ) -> None:
        """What's plugged in, and anything odd about it, like a "stick" that can also type."""
        if ctx.invoked_subcommand is None:
            output.show(
                ("hardware",),
                "usb",
                as_json,
                stable,
                None,
                from_snapshot,
                brief=brief,
                agent=AgentOptions(fmt, detail, max_bytes, finding),
            )

    app.add_typer(usb_app, name="usb")
    return usb_app
