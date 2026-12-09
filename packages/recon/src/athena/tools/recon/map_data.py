"""What the map reads: what Athena already knows, with no new scanning.

`read` gathers the three graphs `domains/recon/netmap.merge` joins:

- the network devices remembered from earlier scans (`lan_store`), or a scan made just now;
- the Bluetooth devices from a search made just now, or else the owner's Bluetooth memory, only
  if they turned it on;
- this machine's live connections, read locally (`connections.collect`, which keeps no remote
  address).

Nothing here sends a packet or transmits. The CLI and the Recon page both call it, and the page
passes what it has already read, so the map and the cards always agree.
"""

from athena.domains.recon import bluetooth, connections, netmap, network, radio


def bluetooth_memory() -> dict:
    """The owner's Bluetooth memory, summarised, or {} when remembering is off."""
    from athena.tools.recon import bluetooth_memory as memory

    if not memory.enabled():
        return {}
    return bluetooth.summary(memory.load())


def read(
    names: bool = False,
    network_scan: dict | None = None,
    network_findings: list | None = None,
    radio_data: dict | None = None,
    connections_data: dict | None = None,
    hints: dict[str, str] | None = None,
) -> dict:
    """The merged map. Pass data already read to skip reading it again."""
    from athena.tools.recon import lan_store

    scope = lan_store.ranges()
    memory = lan_store.load_memory()
    seen = {
        mac: device["scans"]
        for entry in memory["ranges"].values()
        for mac, device in entry["devices"].items()
    }
    networks = []
    scanned = network_scan.get("range") if network_scan else ""
    if network_scan:
        networks.append(network.graph(network_scan))
    for scope_range, entry in memory["ranges"].items():
        if scope_range != scanned and entry["devices"]:
            networks.append(network.graph_from_memory(scope_range, entry, names))
    if connections_data is None:
        connections_data = connections.collect()
    if radio_data is None:
        radio_data = radio.collect(names=names)
    radio_findings, _checks = radio.judge(radio_data)
    connection_findings, _checks = connections.judge(connections_data)
    remembered = bluetooth_memory()
    if isinstance(radio_data.get("scan"), dict) and not radio_data["scan"].get("failure"):
        bt_graph = radio.bluetooth_graph(radio_data)
    elif remembered.get("devices"):
        bt_graph = radio.bluetooth_memory_graph(remembered, names)
    else:
        bt_graph = None
    adapter = next((f for f in radio_findings if f.rule == "recon.bt.radio"), None)
    state = {
        "state": adapter.title if adapter else "Bluetooth: couldn't check",
        "present": not (adapter and adapter.title == "No Bluetooth radio found"),
        "remembering": _remembering(),
        "remembered": len(remembered.get("devices", [])),
        "again": int(remembered.get("more_than_once") or 0),
    }
    bluez = (radio_data.get("bluetooth") or {}).get("bluez")
    if isinstance(bluez, dict) and not bluez.get("failure"):
        state["paired"] = int(bluez.get("paired") or 0)
        state["connected"] = int(bluez.get("connected") or 0)
    return netmap.merge(
        networks,
        bt_graph,
        connections.graph(connections_data),
        findings={
            "network": list(network_findings or []),
            "connections": connection_findings,
            "radio": radio_findings,
        },
        seen=seen,
        scope=scope,
        bluetooth_state=state,
        names=names,
        hints=hints,
    )


def _remembering() -> bool:
    from athena.tools.recon import bluetooth_memory as memory

    return memory.enabled()
