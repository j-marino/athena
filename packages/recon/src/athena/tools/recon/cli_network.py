"""`athena recon network`: the devices on your own network, after you set its range and agree.

The only recon command that probes other devices. Its rules (decision 55, as the owner changed it):

- `scope add` is the only way a range gets in, and it checks the range is private, small and one
  this machine is directly connected to. Athena suggests the current range as a command to copy,
  and never adds it.
- `scope add` and `scan` each ask for the sudo password, every time, after naming the range and
  what's sent. That's how Athena knows a person agreed: an agent can type yes. No option skips it.
- Nothing about the router or Wi-Fi is kept to recognise a network by, so the person who agrees is
  also who says it's the same network as before. The question tells them what depends on that.
- What it remembers is in `lan_store.py`: devices only, keyed by range, never a Wi-Fi name.
"""

import json
import sys
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from typing import Annotated

import typer
from rich.text import Text

from athena import __version__, contract
from athena.contract import Report
from athena.core import board, grants
from athena.core import report_view as rv
from athena.core.agent_options import JsonOption, Options, shared_options
from athena.domains.recon import network, render
from athena.safety import probe
from athena.tools.recon import lan_store, output

WORDS = replace(render.WORDS, subject="Your network", names=network.CHECK_NAMES)
TIP = "Add --details for every device's ports, names and services."
NO_TERMINAL = (
    "Nothing was done. Only a person can add or scan a network, by typing their sudo password in "
    "a terminal. If you're an agent, ask them to do it."
)
ASK_PERSON = "Ask the person to add this network themselves."

app = typer.Typer(
    invoke_without_command=True,
    help="The devices on your own network. Scans only a range you added, after you agree.",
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
    if not terminal():
        return [Text(ASK_PERSON)] if not lan_store.ranges() else []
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
def main(ctx: typer.Context, as_json: JsonOption = False) -> None:
    """The devices on your own network. Scans only a range you added, after you agree."""
    if ctx.invoked_subcommand is not None:
        return
    entries = lan_store.entries()
    if as_json:
        scope = [entry["range"] for entry in entries]
        nearby = [r for r in network.suggestions(_local()["interfaces"]) if r not in scope]
        data = {"scope": scope, "on_these_but_not_in_scope": nearby}
        output.console.print_json(json.dumps(contract.data_envelope("recon", "network", data)))
        return
    if entries:
        output.console.print(Text("Your scope: " + ", ".join(e["range"] for e in entries)))
    else:
        output.console.print(Text("Your scope is empty, so Athena won't scan anything."))
    for line in _suggest(_local()):
        output.console.print(line)
    output.console.print(
        Text(
            "athena recon network scan     find the devices in your scope, after you agree\n"
            "athena recon network listen   hear what devices announce, contacting none of them\n"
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
    """Allow Athena to scan a range. Asks for your sudo password, so only you can."""
    local = _local()
    try:
        item = network.check_range(value, local["interfaces"], interface)
        asked = f"This lets Athena scan {item['range']}, each time you agree to it."
        approve(asked, f"sudo password to add {item['range']}: ", False)
        item = lan_store.add(value, interface, local)
    except network.ScopeRefused as exc:
        output.fail(str(exc), False, contract.EXIT_USAGE)
    output.console.print(
        Text(
            f"Added {item['range']} (on {item['interface']}). Athena will scan it only when you "
            "run athena recon network scan and type your password."
        )
    )


@scope_app.command("list")
def scope_list(as_json: JsonOption = False) -> None:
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


# Kept so older scripts get a clear answer rather than a usage error. It agrees to nothing.
YesOption = Annotated[
    bool,
    typer.Option("--yes", "-y", help="No longer skips anything: your password is always asked."),
]


def terminal() -> bool:
    return sys.stdin.isatty()


def approve(what: str, question: str, as_json: bool) -> None:
    """Return once a person agreed to this by typing their sudo password. Stops if nobody does."""
    if not terminal():
        output.fail(NO_TERMINAL, as_json, contract.EXIT_USAGE)
    output.err_console.print(Text(what))
    output.err_console.print(Text(network.YOURS, style="bold"))
    output.err_console.print(Text("Type your sudo password to agree. Ctrl+C says no."))
    if refused := probe.person_refused(question):
        output.fail(f"{refused} Nothing was sent or changed.", as_json)


def _chosen(value: str, as_json: bool) -> dict:
    entries = lan_store.entries()
    if value:
        try:
            item = lan_store.entry(value)
        except network.ScopeRefused as exc:
            output.fail(str(exc), as_json, contract.EXIT_USAGE)
        if item is None:
            how = f"Add it first with athena recon network scope add {network.text(value, 50)}"
            output.fail(
                f"{value} isn't in your scope, so Athena won't scan it. "
                + (how if terminal() else ASK_PERSON),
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
            "Your scope is empty, so Athena won't scan anything. "
            + (f"Only you can add a range.{hint}" if terminal() else ASK_PERSON),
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
@shared_options("stable", "details", "brief")
def scan(
    options: Options,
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
    deep: Annotated[
        bool,
        typer.Option(
            "--deep",
            help="Also ask smart devices their model and firmware, and try riskier ports.",
        ),
    ] = False,
    graph: Annotated[
        bool, typer.Option("--graph", help="Print the devices as nodes and edges, as JSON.")
    ] = False,
) -> None:
    """Find the devices in your scope and what they are. Asks for your sudo password."""
    data, findings, checks = run_scan(value, rate, limit, options.as_json or graph, deep)
    if graph:
        typer.echo(json.dumps(network.graph(data), indent=1, sort_keys=True))
        return
    shown = partial(
        rv.renderables, view(data, findings, checks), options.details, options.brief, tip=TIP
    )
    options.show(_report(data, findings, checks), shown, output.console)


def run_scan(value: str, rate: int, limit: int, as_json: bool, deep: bool = False):
    """Check the range, ask, scan, and remember a finished scan. Returns data, findings, checks.

    `athena recon map --scan` uses this too, so both ask the same question the same way.
    """
    item = _chosen(value, as_json)
    local = _local()
    try:
        network.check_range(item["range"], local["interfaces"], item["interface"])
    except network.ScopeRefused as exc:
        output.fail(f"Not scanned. {exc}", as_json, contract.EXIT_USAGE)
    sent = network.what_is_sent(item["range"], rate, limit, deep)
    question = f"sudo password to scan {item['range']} now: "
    if board.known_agent() or not terminal():
        try:
            left = grants.spend("deep-scan" if deep else "scan", item["range"])
        except grants.GrantError as exc:
            if not terminal():
                output.fail(f"{NO_TERMINAL} {exc}", as_json, contract.EXIT_USAGE)
            approve(sent, question, as_json)
        else:
            output.err_console.print(Text(f"{sent}\nA person allowed this. {left} more after it."))
    else:
        approve(sent, question, as_json)
    # Imported here, so no other command ever loads the code that sends.
    from athena.tools.recon import lan_scan

    def progress(message: str) -> None:
        output.err_console.print(Text(message, style="dim"))

    try:
        data = lan_scan.scan(item, local, rate, limit, progress=progress, deep=deep)
    except lan_scan.Refused as exc:
        output.fail(str(exc), as_json, contract.EXIT_USAGE)
    findings, checks = lan_store.judge_and_remember(data, item["range"])
    if data["stopped"]:
        output.err_console.print(
            Text("Stopped early. Here's what was found; none of it was remembered.", style="yellow")
        )
    return data, findings, checks


@app.command()
@shared_options("stable", "details", "brief")
def listen(
    options: Options,
    value: Annotated[
        str, typer.Argument(metavar="[RANGE]", help="Which range in your scope.")
    ] = "",
    seconds: Annotated[
        int, typer.Option("--seconds", min=10, max=600, help="How long to listen. Default 60.")
    ] = 60,
) -> None:
    """Hear what devices announce by themselves. Contacts none of them, and remembers nothing."""
    from athena.tools.recon import lan_hear

    item = _chosen(value, options.as_json)
    local = _local()
    try:
        network.check_range(item["range"], local["interfaces"], item["interface"])
        data = lan_hear.listen(
            item,
            local,
            seconds,
            progress=lambda message: output.err_console.print(Text(message, style="dim")),
        )
    except (network.ScopeRefused, lan_scan_refused()) as exc:
        output.fail(str(exc), options.as_json, contract.EXIT_USAGE)
    memory = lan_store.load_memory()["ranges"].get(item["range"], {})
    data["known"] = memory.get("devices", {})
    findings, checks = network.judge_heard(data)
    shown = partial(
        rv.renderables, view(data, findings, checks), options.details, options.brief, tip=TIP
    )
    options.show(_report(data, findings, checks, "network listen"), shown, output.console)


def lan_scan_refused() -> type[Exception]:
    from athena.tools.recon import lan_scan

    return lan_scan.Refused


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


# Left out on purpose, and said so, which doesn't make the rest of a report partial.
_OPTIONAL = frozenset({"recon.network.identify", "recon.network.silent"})


def _report(data: dict, findings, checks, command: str = "network scan") -> Report:
    bad = any(
        check.status == "failed" or (check.status == "skipped" and check.id not in _OPTIONAL)
        for check in checks
    )
    return Report(
        "recon",
        command,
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
def devices(as_json: JsonOption = False) -> None:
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
def changes(as_json: JsonOption = False) -> None:
    """What changed since the last finished scan, from what's saved. Sends nothing."""
    memory = lan_store.load_memory()
    if as_json:
        data = {
            scope: {"scans": entry["scans"], "changes": entry.get("changes")}
            for scope, entry in memory["ranges"].items()
        }
        typer.echo(json.dumps(contract.data_envelope("recon", "network changes", data)))
        return
    if not memory["ranges"]:
        output.console.print(Text("Nothing is remembered. Run athena recon network scan first."))
        return
    for scope, entry in memory["ranges"].items():
        saved = entry.get("changes")
        if saved is None:
            output.console.print(
                Text(f"{scope}: no changes saved yet. The next scan compares with this one.")
            )
            continue
        output.console.print(
            Text(
                f"{scope}: compared with the scan before ({saved['since'] or 'unknown time'}), "
                f"at {saved['at']}",
                "bold",
            )
        )
        lines = _change_lines(saved, entry["devices"])
        output.console.print(
            Text("\n".join(lines) if lines else "  Nothing changed that Athena saw.")
        )
    output.console.print(
        Text(
            "Phones sleep and change addresses, so not being seen this time doesn't prove a device "
            "has left.",
            style="dim",
        )
    )


def _change_lines(saved: dict, devices: dict) -> list[str]:
    def who(mac: str) -> str:
        device = devices.get(mac, {})
        given = device.get("label") or (device.get("names") or [""])[0]
        return f"{given} ({mac})" if given else mac

    lines = []
    if saved["new"]:
        lines.append("  New since then: " + ", ".join(who(m) for m in saved["new"]))
    if saved["not_seen"]:
        lines.append("  Not seen this time: " + ", ".join(who(m) for m in saved["not_seen"]))
    for mac, change in saved["ports"].items():
        if change["opened"]:
            lines.append(
                f"  Ports now open on {who(mac)}: " + ", ".join(map(str, change["opened"]))
            )
        if change["closed"]:
            lines.append(
                f"  Ports not open this time on {who(mac)}: "
                + ", ".join(map(str, change["closed"]))
            )
    for mac, change in saved["kinds"].items():
        was, now = network.KINDS[change["from"]][0], network.KINDS[change["to"]][0]
        lines.append(f"  Kind changed on {who(mac)}: {was} to {now} (both guesses)")
    return lines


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
