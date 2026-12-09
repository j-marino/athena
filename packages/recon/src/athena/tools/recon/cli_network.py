"""`athena recon network`: the devices on your own network, after you set its range and say yes.

The only recon command that probes other devices. Its rules (decision 55, as the owner changed it):

- `scope add` is the only way a range gets in, and it checks the range is private, small and one
  this machine is directly connected to. Athena suggests the current range as a command to copy,
  and never adds it.
- `scan` asks every time, naming the range, what's sent and how long it takes. `--yes` agrees for
  that one run. With no terminal to ask on and no `--yes`, it refuses and sends nothing.
- What it remembers is in `lan_store.py`: devices only, keyed by range, never a Wi-Fi name.
"""

import json
import sys
from dataclasses import replace
from datetime import UTC, datetime
from typing import Annotated

import typer
from rich.text import Text

from athena import __version__, contract
from athena.contract import Report
from athena.core import report_view as rv
from athena.domains.recon import network, render
from athena.tools.recon import lan_store, output

WORDS = replace(render.WORDS, subject="Your network", names=network.CHECK_NAMES)
TIP = "Add --details for every device's ports, names and services."
NO_TERMINAL = (
    "Not scanned: this sends packets to every device in the range, so Athena asks first, and "
    "there's no terminal to ask on. Run it in a terminal, or add --yes to agree for this one run."
)
YOURS = (
    "Only scan a network that's yours, or one you have permission to scan. The range alone can't "
    "tell your home from a café that uses the same numbers."
)

app = typer.Typer(
    invoke_without_command=True,
    help="The devices on your own network. Scans only a range you added, after you say yes.",
)
scope_app = typer.Typer(help="The ranges Athena may scan. Only you add them.")
app.add_typer(scope_app, name="scope")


def register(parent: typer.Typer) -> None:
    parent.add_typer(app, name="network")


def _local() -> dict:
    found = network.local()
    if found.get("failure"):
        output.fail("Couldn't read this machine's network interfaces (ip -j addr).", False)
    return found


def _suggest(local: dict) -> list[Text]:
    lines = []
    for suggestion in network.suggestions(local["interfaces"]):
        if suggestion not in lan_store.ranges():
            lines.append(
                Text(
                    "This machine is on "
                    f"{suggestion}. If it's your network, you can add it yourself:\n"
                    f"  athena recon network scope add {suggestion}"
                )
            )
    return lines


@app.callback()
def main(ctx: typer.Context) -> None:
    """The devices on your own network. Scans only a range you added, after you say yes."""
    if ctx.invoked_subcommand is not None:
        return
    entries = lan_store.entries()
    if entries:
        output.console.print(Text("Your scope: " + ", ".join(e["range"] for e in entries)))
    else:
        output.console.print(Text("Your scope is empty, so Athena won't scan anything."))
    for line in _suggest(_local()):
        output.console.print(line)
    output.console.print(
        Text(
            "athena recon network scan     find the devices in your scope, after you say yes\n"
            "athena recon network devices  what Athena remembers from earlier scans",
            style="dim",
        )
    )


# ---- The scope


@scope_app.command("add")
def scope_add(
    value: Annotated[str, typer.Argument(metavar="RANGE", help="Like 192.168.1.0/24.")],
    interface: Annotated[
        str,
        typer.Option(
            "--interface", help="The interface it's on. Needed for a container bridge's range."
        ),
    ] = "",
) -> None:
    """Allow Athena to scan a range. Only private networks this machine is on."""
    try:
        item = lan_store.add(value, interface)
    except network.ScopeRefused as exc:
        output.fail(str(exc), False, contract.EXIT_USAGE)
    output.console.print(
        Text(
            f"Added {item['range']} (on {item['interface']}). Athena will scan it only when you "
            "run athena recon network scan and say yes."
        )
    )


@scope_app.command("list")
def scope_list(as_json: output.JsonOption = False) -> None:
    """The ranges you allowed Athena to scan."""
    entries = lan_store.entries()
    if as_json:
        typer.echo(json.dumps(contract.data_envelope("recon", "network scope list", entries)))
        return
    if not entries:
        output.console.print(Text("Your scope is empty, so Athena won't scan anything."))
    for item in entries:
        output.console.print(Text(f"{item['range']}  on {item['interface'] or 'any interface'}"))
    for line in _suggest(_local()):
        output.console.print(line)


@scope_app.command("remove")
def scope_remove(
    value: Annotated[str, typer.Argument(metavar="RANGE")],
) -> None:
    """Stop allowing a range. Forgets the devices remembered for it too."""
    try:
        removed = lan_store.remove(value)
    except network.ScopeRefused as exc:
        output.fail(str(exc), False, contract.EXIT_USAGE)
    output.console.print(Text(f"Removed {removed}, and forgot its devices."))


# ---- Scanning

YesOption = Annotated[
    bool,
    typer.Option("--yes", "-y", help="Don't ask first, for this run only. It still scans."),
]


def terminal() -> bool:
    return sys.stdin.isatty()


def agreed(yes: bool, as_json: bool, scope: str, rate: int, limit: int) -> bool:
    """True once a person said yes for this run. Refuses when there's no one to ask."""
    if yes:
        return True
    if not terminal():
        output.fail(NO_TERMINAL, as_json, contract.EXIT_USAGE)
    output.err_console.print(Text(network.what_is_sent(scope, rate, limit)))
    output.err_console.print(Text(YOURS, style="bold"))
    return typer.confirm(f"Scan {scope} now?", default=False, err=True)


def _chosen(value: str, as_json: bool) -> dict:
    entries = lan_store.entries()
    if value:
        try:
            item = lan_store.entry(value)
        except network.ScopeRefused as exc:
            output.fail(str(exc), as_json, contract.EXIT_USAGE)
        if item is None:
            output.fail(
                f"{value} isn't in your scope, so Athena won't scan it. Add it first with "
                f"athena recon network scope add {network.text(value, 50)}",
                as_json,
                contract.EXIT_USAGE,
            )
        return item
    if len(entries) == 1:
        return entries[0]
    if not entries:
        hint = "".join(
            f" This machine is on {s}: athena recon network scope add {s}"
            for s in network.suggestions(network.local().get("interfaces", []))[:1]
        )
        output.fail(
            "Your scope is empty, so Athena won't scan anything. Only you can add a range." + hint,
            as_json,
            contract.EXIT_USAGE,
        )
    output.fail(
        "Your scope has several ranges. Name the one to scan: "
        + ", ".join(e["range"] for e in entries),
        as_json,
        contract.EXIT_USAGE,
    )
    raise AssertionError  # output.fail always exits


@app.command()
def scan(
    value: Annotated[
        str, typer.Argument(metavar="[RANGE]", help="Which range in your scope.")
    ] = "",
    yes: YesOption = False,
    rate: Annotated[
        int,
        typer.Option(
            "--rate", min=1, max=network.MAX_RATE, help="Most probes a second. Default 50."
        ),
    ] = network.RATE,
    limit: Annotated[
        int,
        typer.Option(
            "--time-limit",
            min=10,
            max=network.MAX_LIMIT,
            help="Stop after this many seconds. Default 120.",
        ),
    ] = network.LIMIT,
    as_json: output.JsonOption = False,
    stable: output.StableOption = False,
    graph: Annotated[
        bool, typer.Option("--graph", help="Print the devices as nodes and edges, as JSON.")
    ] = False,
    details: output.DetailsOption = False,
    brief: output.BriefOption = False,
) -> None:
    """Find the devices in your scope and what they are. Asks first, every time."""
    data, findings, checks = run_scan(value, yes, rate, limit, as_json or graph)
    if graph:
        typer.echo(json.dumps(network.graph(data), indent=1, sort_keys=True))
        return
    if as_json:
        typer.echo(_report(data, findings, checks).to_json(stable))
        return
    for part in rv.renderables(view(data, findings, checks), details, brief, tip=TIP):
        output.console.print(part)


def run_scan(value: str, yes: bool, rate: int, limit: int, as_json: bool):
    """Check the range, ask, scan, and remember a finished scan. Returns data, findings, checks.

    `athena recon map --scan` uses this too, so both ask the same question the same way.
    """
    item = _chosen(value, as_json)
    local = _local()
    try:
        network.check_range(item["range"], local["interfaces"], item["interface"])
    except network.ScopeRefused as exc:
        output.fail(f"Not scanned. {exc}", as_json, contract.EXIT_USAGE)
    if not agreed(yes, as_json, item["range"], rate, limit):
        output.fail("Nothing was sent.", as_json)
    # Imported here, so no other command ever loads the code that sends.
    from athena.tools.recon import lan_scan

    def progress(message: str) -> None:
        output.err_console.print(Text(message, style="dim"))

    try:
        data = lan_scan.scan(item, local, rate, limit, progress=progress)
    except lan_scan.Refused as exc:
        output.fail(str(exc), as_json, contract.EXIT_USAGE)
    findings, checks = lan_store.judge_and_remember(data, item["range"])
    if data["stopped"]:
        output.err_console.print(
            Text("Stopped early. Here's what was found; none of it was remembered.", style="yellow")
        )
    return data, findings, checks


def view(data: dict, findings, checks) -> rv.View:
    """Devices grouped by kind, then what to look at, in core's shared layout."""
    kind_of = {d["mac"] or d["address"]: d["kind"] for d in network.devices(data)}
    devices = [f for f in findings if f.rule == "recon.network.device"]
    found = {kind_of.get(f.subject, "unknown") for f in devices}
    sections = {f"kind:{k}": _upper(network.KINDS[k][1]) for k in network.KINDS if k in found}
    sections["findings"] = "What to look at"
    pairs = [(f"kind:{kind_of.get(f.subject, 'unknown')}", f) for f in devices]
    pairs += [("findings", f) for f in findings if f.rule != "recon.network.device"]
    return rv.build(sections, pairs, [("findings", c) for c in checks], WORDS)


def _upper(words: str) -> str:
    return words[:1].upper() + words[1:]


def _report(data: dict, findings, checks) -> Report:
    bad = any(check.status in ("failed", "skipped") for check in checks)
    return Report(
        "recon",
        "network scan",
        "partial" if bad else "ok",
        {"range": data["range"]},
        (),
        tuple(checks),
        tuple(findings),
        (),
        __version__,
        datetime.now(UTC).isoformat(timespec="seconds"),
        contract.EXIT_OK,
        {"seconds": data.get("seconds", 0), "sent": data.get("sent", {})},
    )


# ---- What's remembered


@app.command()
def devices(as_json: output.JsonOption = False) -> None:
    """The devices Athena remembers from earlier scans. Sends nothing."""
    memory = lan_store.load_memory()
    if as_json:
        typer.echo(json.dumps(contract.data_envelope("recon", "network devices", memory["ranges"])))
        return
    if not memory["ranges"]:
        output.console.print(Text("Nothing is remembered. Run athena recon network scan first."))
        return
    for scope, entry in memory["ranges"].items():
        output.console.print(
            Text(f"{scope}: {len(entry['devices'])} devices, from {entry['scans']} scans", "bold")
        )
        rows = sorted(entry["devices"].items(), key=lambda kv: (kv[1]["kind"], kv[0]))
        for mac, device in rows:
            name = device["label"] or (device["names"][0] if device["names"] else "")
            kind = network.KINDS.get(device["kind"], network.KINDS["unknown"])[0]
            parts = [mac, kind, device["maker"] or "maker unknown"]
            seen = f"seen in {device['scans']} scans, last {device['last_seen'][:10]}"
            line = "  " + ", ".join(p for p in [name, *parts] if p) + f"; {seen}"
            output.console.print(Text(line))
    output.console.print(
        Text('Name one: athena recon network name MAC "Living room TV"', style="dim")
    )


@app.command()
def name(
    mac: Annotated[str, typer.Argument(metavar="MAC", help="Its hardware address.")],
    label: Annotated[str, typer.Argument(metavar="NAME", help='Like "Living room TV".')],
) -> None:
    """Give a remembered device a name of your own."""
    wanted = network.normal_mac(mac)
    memory = lan_store.load_memory()
    if not wanted or not network.label(memory, wanted, label):
        output.fail(
            f"{network.text(mac, 40)} isn't a device Athena remembers. See athena recon network "
            "devices.",
            False,
            contract.EXIT_USAGE,
        )
    lan_store.save_memory(memory)
    output.console.print(Text(f"Named {wanted} {network.text(label, 60)!r}."))


@app.command()
def forget(
    target: Annotated[
        str, typer.Argument(metavar="[MAC|RANGE]", help="One device, or one range's devices.")
    ] = "",
    everything: Annotated[bool, typer.Option("--all", help="Forget every device.")] = False,
) -> None:
    """Forget remembered devices. Your scope stays as it is."""
    if everything:
        lan_store.forget_all()
        output.console.print(Text("Forgot every device. The file is gone."))
        return
    if not target:
        output.fail("Say what to forget: a hardware address, a range, or --all.", False, 2)
    memory = lan_store.load_memory()
    key = network.normal_mac(target) or target.strip()
    try:
        key = key if network.normal_mac(key) else str(network.parse_range(key))
    except network.ScopeRefused as exc:
        output.fail(str(exc), False, contract.EXIT_USAGE)
    if not network.forget(memory, key):
        output.fail(f"Nothing remembered for {network.text(target, 50)}.", False)
    lan_store.save_memory(memory)
    output.console.print(Text(f"Forgot {key}."))
