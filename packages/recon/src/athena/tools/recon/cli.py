"""Command-line interface for recon: `athena recon` and its sections.

Each section has its own file, which adds its commands through `register`. Adding a section means
a new file and one `register` line at the bottom of this one.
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
from athena.domains.recon.sections import DEFAULT
from athena.tools.recon import (
    cli_connections,
    cli_found,
    cli_map,
    cli_network,
    cli_public,
    cli_radio,
    cli_usb,
    output,
)

EXAMPLES = """\
Examples:
athena recon                  hardware, connections and radio, on one screen
athena recon usb              what's plugged in, and anything odd about it
athena recon usb found        steps for a USB stick you found
athena recon connections      what this machine talks to
athena recon radio            Wi-Fi and Bluetooth around you
athena recon radio --bluetooth-scan   search for Bluetooth devices, after you say yes
athena recon radio remember on        remember devices between searches (off until you do)
athena recon radio devices            devices from past searches, if you remember them
athena recon public           what the internet sees of this connection
athena recon network scan     the devices on your own network, in a range you added
athena recon map              your network, Bluetooth and the internet, drawn as a tree
athena recon --details       every explanation and command
athena recon --brief          only what needs attention, or couldn't be checked
athena recon --json           the same, for a script to read

Recon only listens, unless you ask. It reads what this machine already knows, and never rescans
Wi-Fi. It searches for Bluetooth devices only with `athena recon radio --bluetooth-scan`, after
you say yes. It scans a network only with `athena recon network scan` (or `map --scan`), in a
range you added with `athena recon network scope add`, and after you say yes. Other people's
names and addresses are never kept, unless you turn on remembering Bluetooth devices, which keeps
devices but never where you were. `athena recon public` contacts stat.ripe.net only when you run it.

Every section says what it could not check, and never reports that as fine."""
app = typer.Typer(invoke_without_command=True, epilog=EXAMPLES)


@app.callback()
def main(
    ctx: typer.Context,
    as_json: output.JsonOption = False,
    stable: output.StableOption = False,
    save_snapshot: output.SaveOption = None,
    from_snapshot: output.FromOption = None,
    details: output.DetailsOption = False,
    brief: output.BriefOption = False,
    fmt: FormatOption = None,
    detail: DetailOption = Detail.normal,
    max_bytes: MaxBytesOption = None,
    finding: FindingOption = None,
) -> None:
    """What's plugged in, what this machine talks to, and what's around you."""
    if ctx.invoked_subcommand is None:
        output.show(
            DEFAULT,
            "all",
            as_json,
            stable,
            save_snapshot,
            from_snapshot,
            None,
            details,
            brief,
            AgentOptions(fmt, detail, max_bytes, finding),
        )


usb_app = cli_usb.register(app)
cli_found.register(usb_app)
cli_connections.register(app)
cli_radio.register(app)
cli_public.register(app)
cli_network.register(app)
cli_map.register(app)
