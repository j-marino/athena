"""Radio: Wi-Fi and Bluetooth around you, from what the machine already heard.

Everything here only listens (docs/recon-plan.md, section 6). Wi-Fi comes from NetworkManager's
existing list (`--rescan no`), so nothing is transmitted, and the list is as old as its last scan.
Saved networks are counted from `TYPE,AUTOCONNECT` only, so their names never reach Athena. Your
own Wi-Fi address is read from sysfs. Bluetooth comes from rfkill, sysfs and, only when the service
is already running, BlueZ's cache over D-Bus. Never `bluetoothctl`, which can hang for minutes, and
never discovery, which transmits and changes the adapter.

Other people's names are dropped in `collect`, before a snapshot exists, unless a person asked
for them for that run (decision 58). Nearby hardware addresses are never kept at all, not even
with names: a maker's name is looked up from them instead.

Trackers that follow you aren't looked for (decision 62). Spotting one needs a history of where
you've been, which is exactly what Athena never keeps.
"""

import re
from pathlib import Path

from athena.contract import Action, Check, Evidence, Finding
from athena.core import parsing
from athena.core.sanitize import sanitize
from athena.domains.recon import bluetooth, section
from athena.safety import probe

NAME = "radio"
TITLE = "Radio"
SYS_ROOT = Path("/sys")
OUI_FILE = Path("/usr/share/hwdata/oui.txt")

WIFI_LIST = (
    "nmcli",
    "-t",
    "-f",
    "IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN,FREQ",
    "device",
    "wifi",
    "list",
    "--rescan",
    "no",
)
SAVED = ("nmcli", "-t", "-f", "TYPE,AUTOCONNECT", "connection", "show")
RFKILL = ("rfkill", "-J")
BT_SERVICE = ("systemctl", "is-active", "bluetooth")
BT_ENABLED = ("systemctl", "is-enabled", "bluetooth")
# Where systemd-rfkill saves each radio's block, to put it back at boot, and the kernel's command
# line, where `systemd.restore_state=0` turns that off.
RFKILL_STATE = Path("/var/lib/systemd/rfkill")
CMDLINE = Path("/proc/cmdline")
BLUEZ = (
    "busctl",
    "--json=short",
    "call",
    "org.bluez",
    "/",
    "org.freedesktop.DBus.ObjectManager",
    "GetManagedObjects",
)
# Other networks on your channel before Athena calls it crowded. 2.4 GHz channels overlap their
# neighbours, so more is normal there. These are rough: a router's channel width isn't in the list.
CROWDED = {"2.4 GHz": 5, "5 GHz": 3, "6 GHz": 3}
_SECURITY = re.compile(r"[A-Za-z0-9. -]{0,40}")
_SERVICE_STATES = frozenset({"active", "inactive", "failed", "activating", "deactivating"})
_ENABLED_STATES = frozenset(
    {"enabled", "enabled-runtime", "disabled", "static", "masked", "alias", "indirect", "linked"}
)
_OUI_LINE = re.compile(r"^([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})\s+\(hex\)\s+(.+)$")
_LIST_COMMAND = ("nmcli", "-f", "IN-USE,SSID,SECURITY,SIGNAL,CHAN", "device", "wifi", "list")
_LIST = Action(
    "list", "See the list yourself, without a rescan", (*_LIST_COMMAND, "--rescan", "no")
)


# ---- Collecting. The only part that reads the machine.


def collect(
    names: bool = False,
    sys_root: Path | None = None,
    oui_file: Path | None = None,
    scan: dict | None = None,
    rfkill_state: Path | None = None,
    cmdline: Path | None = None,
) -> dict:
    """Read what's around. Without `names`, nothing here can say who or where anyone is.

    `scan` is what `tools/recon/bluetooth_scan.py` found, when a person asked for a Bluetooth
    search that time. Collecting never searches by itself.
    """
    data = {
        "names": bool(names),
        "wifi": _collect_wifi(names, oui_file or OUI_FILE),
        "saved": _collect_saved(),
        "address": _collect_address(sys_root or SYS_ROOT),
        "bluetooth": _collect_bluetooth(names, sys_root or SYS_ROOT),
    }
    data["bluetooth"]["block_lasts"] = block_lasts(rfkill_state or RFKILL_STATE, cmdline or CMDLINE)
    if scan is not None:
        data["scan"] = _kept_scan(scan, names)
    return data


def block_lasts(state_dir: Path, cmdline: Path) -> bool | None:
    """Whether an rfkill block here is put back after a restart, or None if that can't be told.

    systemd-rfkill saves each radio's state in `state_dir` when it changes, and restores it at boot,
    unless the kernel's command line says `systemd.restore_state=0`.
    """
    try:
        words = cmdline.read_text(encoding="utf-8", errors="replace").split()
    except OSError:
        words = None
    if words is not None and "systemd.restore_state=0" in words:
        return False
    try:
        saved = state_dir.is_dir()
    except OSError:
        return None
    if not saved or words is None:
        return None
    return True


def makers(addresses: set[str], oui_file: Path = OUI_FILE) -> dict[str, str]:
    """Makers for hardware addresses, keyed by their first three bytes, like `00-1A-7D`.

    For the Bluetooth search. The addresses themselves are never kept, only the maker's name.
    """
    return _makers(addresses, oui_file)


def maker_of(address: str, found: dict[str, str]) -> str:
    return found.get(_prefix(address), "")


_DEVICE_FIELDS = (
    "kind",
    "maker",
    "rssi",
    "signal",
    "address",
    "paired",
    "connected",
    "new",
    "named",
    "seen",
    "label",
)
_MEMORY_FIELDS = ("searches", "recent", "new", "again", "missing", "more_than_once")
_MEMORY_DEVICE_FIELDS = (
    "id",
    "shown",
    "labelled",
    "kind",
    "maker",
    "how",
    "grouping",
    "searches",
    "recent",
    "now",
    "new",
    "first_seen",
    "last_seen",
    "strongest",
    "signal",
)


def _kept_scan(scan: dict, names: bool) -> dict:
    """Only counts, plain words, and each device's kind and signal. Checked again in `judge`.

    Addresses never get here: the search's `sightings` are taken out for the owner's memory
    first, and dropped here too in case they weren't. Names of devices heard only with `names`.
    The memory's summary holds names, since the owner turned it on to see them.
    """
    if not isinstance(scan, dict):
        return {"failure": "unreadable"}
    kept = {
        key: scan.get(key)
        for key in (
            "failure",
            "seconds",
            "heard",
            "new",
            "paired_nearby",
            "stopped",
            "restore",
            "filtered",
        )
    }
    devices = scan.get("devices") if isinstance(scan.get("devices"), list) else []
    kept["devices"] = []
    for device in devices[:500]:
        if isinstance(device, dict):
            item = {key: device.get(key) for key in _DEVICE_FIELDS if key in device}
            if names and isinstance(device.get("name"), str):
                item["name"] = device["name"]
            kept["devices"].append(item)
    memory = scan.get("memory")
    if isinstance(memory, dict):
        kept["memory"] = {key: memory.get(key) for key in _MEMORY_FIELDS}
        kept["memory"]["devices"] = [
            {key: d.get(key) for key in _MEMORY_DEVICE_FIELDS}
            for d in (memory.get("devices") if isinstance(memory.get("devices"), list) else [])[
                :1000
            ]
            if isinstance(d, dict)
        ]
    elif isinstance(scan.get("memory_error"), str):
        kept["memory_error"] = scan["memory_error"][:200]
    return kept


def _failure(result: probe.ProbeResult) -> str:
    if result.ok:
        return ""
    if result.failure in ("failed", "permission_denied") and result.exit_code is not None:
        return f"failed (exit {result.exit_code})"
    return result.failure or "failed"


def _number(text: str) -> int | None:
    digits = text.strip().split(" ")[0]
    return int(digits) if digits.isdecimal() else None


def _band(freq: int | None) -> str:
    if freq is None:
        return "unknown"
    if freq < 3000:
        return "2.4 GHz"
    return "5 GHz" if freq < 5925 else "6 GHz"


def _collect_wifi(names: bool, oui_file: Path) -> dict:
    result = probe.run(WIFI_LIST)
    if not result.ok:
        return {"failure": _failure(result), "networks": []}
    rows = []
    for line in result.stdout.splitlines():
        fields = parsing.nmcli_fields(line)
        if len(fields) != 7:
            continue
        in_use, ssid, bssid, security, signal, channel, freq = fields
        security = security.strip()
        rows.append(
            {
                "in_use": in_use.strip() == "*",
                "ssid": parsing.nmcli_unescape(ssid),
                "bssid": parsing.nmcli_unescape(bssid),
                "security": security if _SECURITY.fullmatch(security) else "unknown",
                "signal": _number(signal),
                "channel": _number(channel),
                "freq": _number(freq),
            }
        )
    yours = next((row["ssid"] for row in rows if row["in_use"]), "")
    makers = _makers({row["bssid"] for row in rows}, oui_file) if names else {}
    networks = []
    for row in rows:
        # Only what the rules need. The name and the hardware address go here, unless asked.
        kept = {
            "in_use": row["in_use"],
            "hidden": not row["ssid"],
            "same_name_as_yours": bool(yours) and row["ssid"] == yours and not row["in_use"],
            "security": row["security"],
            "signal": row["signal"],
            "channel": row["channel"],
            "band": _band(row["freq"]),
        }
        if names:
            kept["name"] = row["ssid"]
            kept["maker"] = makers.get(_prefix(row["bssid"]), "")
        networks.append(kept)
    return {"failure": "", "networks": networks}


def _prefix(bssid: str) -> str:
    return bssid.upper().replace(":", "-")[:8]


def _locally_administered(address: str) -> bool | None:
    first = address.strip()[:2]
    try:
        return bool(int(first, 16) & 0x02)
    except ValueError:
        return None


def _makers(bssids: set[str], oui_file: Path) -> dict[str, str]:
    """Makers from the hardware-address registry. A random address has no maker."""
    wanted = {_prefix(b) for b in bssids if _locally_administered(b) is False}
    found: dict[str, str] = {}
    if not wanted:
        return found
    try:
        with oui_file.open(encoding="utf-8", errors="replace") as lines:
            for line in lines:
                match = _OUI_LINE.match(line.strip())
                if match and match.group(1) in wanted:
                    found[match.group(1)] = match.group(2).strip()[:60]
                    if len(found) == len(wanted):
                        break
    except OSError:
        pass
    return found


def _collect_saved() -> dict:
    result = probe.run(SAVED)
    if not result.ok:
        return {"failure": _failure(result)}
    wifi = [
        parsing.nmcli_fields(line)
        for line in result.stdout.splitlines()
        if line.startswith("802-11-wireless:")
    ]
    return {
        "failure": "",
        "wifi": len(wifi),
        "autoconnect": sum(1 for fields in wifi if fields[-1] == "yes"),
    }


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _collect_address(sys_root: Path) -> dict:
    """Whether your own Wi-Fi address is random. The address itself isn't kept."""
    net = sys_root / "class" / "net"
    try:
        interfaces = sorted(net.iterdir())
    except OSError:
        return {"failure": "unreadable", "interfaces": []}
    found = []
    for interface in interfaces:
        if not ((interface / "wireless").exists() or (interface / "phy80211").exists()):
            continue
        assign = _read(interface / "addr_assign_type")
        found.append(
            {
                "local": _locally_administered(_read(interface / "address")),
                "assign_type": int(assign) if assign.isdecimal() else None,
                "up": _read(interface / "operstate") == "up",
            }
        )
    return {"failure": "", "interfaces": found}


def _collect_bluetooth(names: bool, sys_root: Path) -> dict:
    data: dict = {}
    result = probe.run(RFKILL)
    radios = parsing.json_or(result.stdout, {}) if result.ok else {}
    radios = radios.get("rfkilldevices", []) if isinstance(radios, dict) else []
    data["rfkill"] = {
        "failure": _failure(result),
        "radios": [
            {"type": str(r.get("type", "")), "soft": str(r.get("soft")), "hard": str(r.get("hard"))}
            for r in radios
            if isinstance(r, dict) and r.get("type") in ("bluetooth", "wlan")
        ],
    }
    try:
        adapters = [p for p in (sys_root / "class" / "bluetooth").iterdir() if "hci" in p.name]
        data["sysfs_adapters"] = len(adapters)
    except FileNotFoundError:
        # No Bluetooth folder means no Bluetooth driver, but only if sysfs itself was there.
        data["sysfs_adapters"] = 0 if (sys_root / "class").is_dir() else None
    except OSError:
        data["sysfs_adapters"] = None
    service = probe.run(BT_SERVICE)
    word = service.stdout.strip()
    if service.failure == "missing_program" or service.failure == "timeout":
        data["service"] = service.failure
    else:
        data["service"] = word if word in _SERVICE_STATES else "unknown"
    enabled = probe.run(BT_ENABLED)
    word = enabled.stdout.strip()
    if enabled.failure in ("missing_program", "timeout"):
        data["enabled"] = enabled.failure
    else:
        # `is-enabled` prints "not-found" for a unit that isn't installed.
        data["enabled"] = word if word in _ENABLED_STATES or word == "not-found" else "unknown"
    # Asking BlueZ while its service is stopped could start it, and starting it can switch the
    # radio on. So the cache is only read when the service is already running.
    if data["service"] == "active":
        data["bluez"] = _collect_bluez(names)
    return data


def _collect_bluez(names: bool) -> dict:
    result = probe.run(BLUEZ)
    if not result.ok:
        return {"failure": _failure(result)}
    data = parsing.json_or(result.stdout, None)
    try:
        objects = data["data"][0]
    except (TypeError, KeyError, IndexError):
        return {"failure": "unreadable"}
    if not isinstance(objects, dict):
        return {"failure": "unreadable"}
    adapters, devices = [], []
    for interfaces in objects.values():
        if not isinstance(interfaces, dict):
            continue
        for kind, store in (("org.bluez.Adapter1", adapters), ("org.bluez.Device1", devices)):
            properties = interfaces.get(kind)
            if isinstance(properties, dict):
                store.append(
                    {k: v.get("data") for k, v in properties.items() if isinstance(v, dict)}
                )
    kept = {
        "failure": "",
        "adapters": [
            {"powered": bool(a.get("Powered")), "discoverable": bool(a.get("Discoverable"))}
            for a in adapters
        ],
        "paired": sum(1 for d in devices if d.get("Paired")),
        "connected": sum(1 for d in devices if d.get("Connected")),
        "heard": sum(1 for d in devices if not d.get("Paired")),
        "recent": sum(1 for d in devices if not d.get("Paired") and "RSSI" in d),
    }
    if names:
        kept["names"] = sorted(
            str(d.get("Alias") or d.get("Name") or "unnamed")[:60]
            for d in devices
            if not d.get("Paired")
        )
    return kept


# ---- Judging. Pure: the same data always gives the same findings.


def _exposed(security: str) -> bool:
    """No encryption, or broken encryption. Kept the same as the overview's rule."""
    return (
        not security
        or security == "--"
        or "WEP" in security
        or (("WPA1" in security or security == "WPA") and "WPA2" not in security)
    )


def _security_word(security: str) -> str:
    return security if security and security != "--" else "no security"


def _plural(count: int, word: str, many: str = "") -> str:
    """`1 device`, `2 devices`, or `2 of them look` with the plural form given."""
    if count == 1:
        return f"{count} {word}"
    return f"{count} {many or word + 's'}"


def _metric(name: str, value) -> Evidence:
    return Evidence("radio", "metric", name, value)


def _overlaps(mine: dict, other: dict) -> bool:
    if other["band"] != mine["band"] or other["channel"] is None or mine["channel"] is None:
        return False
    if mine["band"] == "2.4 GHz":
        # 2.4 GHz channels are 5 MHz apart but about 20 MHz wide, so neighbours within 4 overlap.
        return abs(other["channel"] - mine["channel"]) <= 4
    return other["channel"] == mine["channel"]


def judge(data: dict) -> tuple[list[Finding], list[Check]]:
    if data.get("built") is False:  # A snapshot saved before R4.
        return [], [section.not_built(NAME, TITLE)]
    findings: list[Finding] = []
    checks: list[Check] = []
    parts = (_judge_wifi, _judge_saved, _judge_address, _judge_bluetooth, _judge_scan)
    for judge_part in parts:
        found, ran = judge_part(data)
        findings += found
        checks += ran
    findings.append(_reveals())
    return findings, checks


def _radio_blocked(data: dict, kind: str) -> bool:
    radios = data.get("bluetooth", {}).get("rfkill", {}).get("radios", [])
    ours = [r for r in radios if r.get("type") == kind]
    return bool(ours) and all("blocked" in (r.get("soft"), r.get("hard")) for r in ours)


def _judge_wifi(data: dict) -> tuple[list[Finding], list[Check]]:
    wifi = data.get("wifi", {})
    failure = wifi.get("failure", "")
    check = section.check_id(NAME, "wifi")
    if failure == "missing_program":
        return [], [
            Check(check, "skipped", "nmcli isn't installed, so the Wi-Fi list wasn't read.")
        ]
    if failure:
        return [], [
            Check(
                check,
                "failed",
                f"NetworkManager's Wi-Fi list couldn't be read: {failure}. Check it yourself: "
                + " ".join(_LIST.argv),
            )
        ]
    networks = wifi.get("networks", [])
    named = bool(data.get("names"))
    checks = [Check(check, "ran")]
    if not networks:
        off = _radio_blocked(data, "wlan")
        return [
            section.finding(
                "recon.wifi.summary",
                "wifi",
                "info",
                "certain" if off else "likely",
                "Read from rfkill and NetworkManager's list.",
                "Wi-Fi is switched off" if off else "No Wi-Fi networks in NetworkManager's list",
                (
                    "Saw: the Wi-Fi radio is switched off, so it hears nothing.\n"
                    "Means: nothing nearby can see this machine over Wi-Fi either.\n"
                    "Do: nothing, unless you want Wi-Fi. Then: nmcli radio wifi on"
                )
                if off
                else (
                    "Saw: NetworkManager's list of networks it heard is empty.\n"
                    "Means: it may not have scanned yet, or there's no Wi-Fi card. It doesn't "
                    "prove nothing is near.\n"
                    "Do: open your Wi-Fi menu, which asks for a scan, then check again."
                ),
                _LIST,
                evidence=(_metric("networks", 0), _metric("names_shown", named)),
            )
        ], checks
    findings = [_summary(networks, named), *_yours(networks)]
    open_nearby = [
        n for n in networks if not n["in_use"] and _security_word(n["security"]) == "no security"
    ]
    if open_nearby:
        findings.append(
            section.finding(
                "recon.wifi.open_nearby",
                "wifi:open",
                "info",
                "certain",
                "NetworkManager reports each network's security.",
                f"{len(open_nearby)} open network{'s' if len(open_nearby) != 1 else ''} nearby",
                f"Saw: {len(open_nearby)} network{'s' if len(open_nearby) != 1 else ''} near you "
                "with no password and no encryption.\n"
                "Means: anyone on one of them can read what isn't encrypted by the site or app "
                "itself. They're often cafés or guest networks, and anyone can name one anything.\n"
                "Do: avoid logging in to anything that matters on one, or use a VPN if you join.",
                evidence=(_metric("open", len(open_nearby)),),
            )
        )
    return findings, checks


def _summary(networks: list[dict], named: bool) -> Finding:
    hidden = sum(1 for n in networks if n["hidden"])
    security: dict[str, int] = {}
    bands: dict[str, int] = {}
    for network in networks:
        word = _security_word(network["security"])
        security[word] = security.get(word, 0) + 1
        bands[network["band"]] = bands.get(network["band"], 0) + 1
    by_security = ", ".join(f"{count} {word}" for word, count in sorted(security.items()))
    by_band = ", ".join(f"{count} on {band}" for band, count in sorted(bands.items()))
    count = len(networks)
    lines = [
        f"Saw: {count} network{'s' if count != 1 else ''} in NetworkManager's list ({by_security}; "
        f"{by_band}; {hidden} hidden). Athena didn't ask for a new scan, since that transmits, so "
        "this list is from NetworkManager's last scan and can be minutes old. One router often "
        "shows up more than once, once per band.",
        "Means: this is what any Wi-Fi device here can hear. Counts only: names are left out "
        "unless you ask for them, and are never kept.",
        "Do: to see the names this once, run: athena recon radio --names",
    ]
    if named:
        lines[1] = "Means: this is what any Wi-Fi device here can hear."
        lines[-1] = "Do: nothing to do. The names below are shown this once and not kept."
        lines.append("Nearby, strongest first:")
        for network in networks:
            name = network.get("name") or "(hidden)"
            maker = f", made by {network['maker']}" if network.get("maker") else ""
            mine = " (yours)" if network["in_use"] else ""
            lines.append(
                f"  {name}{mine}: {_security_word(network['security'])}, "
                f"signal {network['signal']}%, channel {network['channel']} "
                f"({network['band']}){maker}"
            )
    return section.finding(
        "recon.wifi.summary",
        "wifi",
        "info",
        "likely",
        "NetworkManager's existing list, read without a rescan.",
        f"{count} Wi-Fi network{'s' if count != 1 else ''} near you",
        "\n".join(lines),
        _LIST,
        evidence=(
            _metric("networks", count),
            _metric("hidden", hidden),
            _metric("names_shown", named),
        ),
        external=named,
    )


def _yours(networks: list[dict]) -> list[Finding]:
    mine = next((n for n in networks if n["in_use"]), None)
    if mine is None:
        return [
            section.finding(
                "recon.wifi.yours",
                "wifi:yours",
                "info",
                "likely",
                "No network in NetworkManager's list is marked as in use.",
                "Not on Wi-Fi",
                "Saw: none of the networks in the list is the one you're using.\n"
                "Means: you're on a cable, or not connected. Channel and twin checks need a "
                "network of yours, so they weren't done.\n"
                "Do: nothing, unless you expected to be on Wi-Fi.",
            )
        ]
    others = [n for n in networks if not n["in_use"] and not n["same_name_as_yours"]]
    sharing = [n for n in others if _overlaps(mine, n)]
    limit = CROWDED.get(mine["band"], 3)
    crowded = len(sharing) >= limit
    exposed = _exposed(mine["security"])
    word = _security_word(mine["security"])
    where = f"channel {mine['channel']} ({mine['band']})"
    verb = "overlap" if mine["band"] == "2.4 GHz" else "use"
    if not sharing:
        share = f"No other networks {verb} your channel"
    else:
        ending = "s" if len(sharing) == 1 else ""
        share = f"{_plural(len(sharing), 'other network')} {verb}{ending} your channel"
    findings = [
        section.finding(
            "recon.wifi.yours",
            "wifi:yours",
            "medium" if exposed else "info",
            "certain",
            "NetworkManager reports the network in use, its security and its signal.",
            f"Your Wi-Fi: {word}, {where}",
            f"Saw: the network you're on uses {word}, with a signal of {mine['signal']}%. "
            f"{share}.\n"
            + (
                "Means: anyone nearby can read what isn't encrypted by the site or app itself.\n"
                "Do: avoid logging in to anything that matters here, use a VPN, or disconnect. "
                "athena overview network says more."
                if exposed
                else "Means: it's protected with a password, so there's nothing to worry about "
                "here.\nDo: nothing."
            ),
            evidence=(
                _metric("signal", mine["signal"]),
                _metric("channel", mine["channel"]),
                _metric("sharing", len(sharing)),
            ),
        )
    ]
    if crowded:
        advice = (
            "If your router has 5 GHz, use that. Otherwise, set the router to channel 1, 6 or 11, "
            "whichever has the fewest networks, since those don't overlap each other."
            if mine["band"] == "2.4 GHz"
            else "Your router's settings may let you pick a quieter channel. Routers often use "
            "wide channels that cover several numbers, which this count can't see, so treat it "
            "as a rough guide."
        )
        findings.append(
            section.finding(
                "recon.wifi.crowded",
                "wifi:channel",
                "low",
                "possible",
                "Counted from NetworkManager's list. Channel width isn't in it.",
                f"Your Wi-Fi shares its channel with {len(sharing)} others",
                f"Saw: {share} on {where}.\n"
                "Means: networks on the same channel take turns to talk, so a busy channel can "
                "make your Wi-Fi slower. It's not a security problem.\n"
                f"Do: {advice} See which channels are busy with the command below.",
                Action(
                    "channels",
                    "See channels and signals",
                    (
                        "nmcli",
                        "-f",
                        "CHAN,SIGNAL,SECURITY",
                        "device",
                        "wifi",
                        "list",
                        "--rescan",
                        "no",
                    ),
                ),
                evidence=(_metric("sharing", len(sharing)), _metric("limit", limit)),
            )
        )
    twins = [n for n in networks if n["same_name_as_yours"] and n["security"] != mine["security"]]
    if twins:
        weaker = [n for n in twins if _exposed(n["security"]) and not exposed]
        kinds = ", ".join(sorted({_security_word(n["security"]) for n in twins}))
        findings.append(
            section.finding(
                "recon.wifi.twin",
                "wifi:twin",
                "medium" if weaker else "low",
                "possible",
                "Compared within this one list. Nothing was stored to compare with later.",
                "A network with your network's name but different security",
                f"Saw: besides yours ({word}), {len(twins)} network{'s' if len(twins) != 1 else ''}"
                f" here use{'s' if len(twins) == 1 else ''} the same name with {kinds}.\n"
                "Means: someone may be pretending to be your network, so your devices join theirs "
                "and they can watch your traffic. That's called an evil twin. It can also be "
                "harmless, like a router's guest or older-device setting.\n"
                "Do: if you didn't set this up, don't join the copy, and turn off joining it "
                "automatically. Check which one you're on with the command below.",
                Action(
                    "check",
                    "See which one you're on",
                    (
                        "nmcli",
                        "-f",
                        "IN-USE,SSID,BSSID,SECURITY,SIGNAL",
                        "device",
                        "wifi",
                        "list",
                        "--rescan",
                        "no",
                    ),
                ),
                evidence=(_metric("twins", len(twins)),),
            )
        )
    return findings


def _judge_saved(data: dict) -> tuple[list[Finding], list[Check]]:
    saved = data.get("saved", {})
    check = section.check_id(NAME, "saved")
    if saved.get("failure") == "missing_program":
        return [], [
            Check(check, "skipped", "nmcli isn't installed, so saved networks weren't counted.")
        ]
    if saved.get("failure"):
        return [], [
            Check(
                check,
                "failed",
                f"NetworkManager's saved list couldn't be read: {saved['failure']}.",
            )
        ]
    count = int(saved.get("wifi", 0))
    auto = int(saved.get("autoconnect", 0))
    plural = "s" if count != 1 else ""
    return [
        section.finding(
            "recon.wifi.saved_places",
            "wifi:saved",
            "info",
            "certain",
            "Counted from NetworkManager's saved connections, without their names.",
            f"Your computer remembers {count} Wi-Fi network{plural}",
            f"Saw: {count} saved Wi-Fi network{plural}, {auto} of them joined automatically.\n"
            "Means: together they say where you've been, like home, work and cafés. Athena only "
            "counted them, and read no names, but NetworkManager keeps the list.\n"
            "Do: forget the ones you won't use again. List them, then delete one by its name.",
            Action(
                "saved", "List saved networks", ("nmcli", "-f", "NAME,TYPE", "connection", "show")
            ),
            Action(
                "forget",
                "Forget one (replace NAME)",
                ("nmcli", "connection", "delete", "NAME"),
                "destructive",
            ),
            evidence=(_metric("saved", count), _metric("autoconnect", auto)),
        )
    ], [Check(check, "ran")]


def _judge_address(data: dict) -> tuple[list[Finding], list[Check]]:
    address = data.get("address", {})
    check = section.check_id(NAME, "address")
    if address.get("failure"):
        return [], [Check(check, "failed", "/sys/class/net couldn't be read.")]
    interfaces = address.get("interfaces", [])
    if not interfaces:
        return [], [
            Check(check, "skipped", "No Wi-Fi card was found, so there's no address to check.")
        ]
    unknown = [i for i in interfaces if i.get("local") is None]
    if unknown:
        return [], [Check(check, "failed", "A Wi-Fi card's address couldn't be read.")]
    up = [i for i in interfaces if i.get("up")] or interfaces
    random = all(i["local"] for i in up)
    connected = any(i.get("up") for i in interfaces)
    when = "on the network you're on" if connected else "right now (not connected)"
    if random:
        finding = section.finding(
            "recon.wifi.address_random",
            "wifi:address",
            "info",
            "certain",
            "Read from /sys/class/net: the address is marked as set by software.",
            "Your Wi-Fi address is random",
            f"Saw: your Wi-Fi card uses a made-up hardware address {when}, not its built-in one.\n"
            "Means: shops, stations and other networks can't use it to recognise your laptop "
            "from place to place.\n"
            "Do: nothing. It's working.",
        )
    else:
        finding = section.finding(
            "recon.wifi.address_random",
            "wifi:address",
            "low",
            "certain",
            "Read from /sys/class/net: the address is the card's built-in one.",
            "Your Wi-Fi address isn't random",
            f"Saw: your Wi-Fi card uses its built-in hardware address {when}.\n"
            "Means: every network you join sees the same address, so shops and stations can "
            "recognise your laptop each time it comes near.\n"
            'Do: tell NetworkManager to use a different address on each network. "stable" '
            "keeps one per network, so your home router still knows you. Replace NAME with your "
            "network's name, then reconnect.",
            Action(
                "randomise",
                "Use a different address per network",
                ("nmcli", "connection", "modify", "NAME", "wifi.cloned-mac-address", "stable"),
                "user_change",
                undo=(
                    "nmcli",
                    "connection",
                    "modify",
                    "NAME",
                    "wifi.cloned-mac-address",
                    "preserve",
                ),
            ),
        )
    return [finding], [Check(check, "ran")]


def _judge_bluetooth(data: dict) -> tuple[list[Finding], list[Check]]:
    bt = data.get("bluetooth", {})
    rfkill = bt.get("rfkill", {})
    radio_check = section.check_id(NAME, "bluetooth")
    nearby_check = section.check_id(NAME, "bluetooth_nearby")
    radios = [r for r in rfkill.get("radios", []) if r.get("type") == "bluetooth"]
    adapters = bt.get("sysfs_adapters")
    service = bt.get("service", "")
    if rfkill.get("failure") and adapters is None:
        return [], [
            Check(
                radio_check,
                "failed",
                f"rfkill and /sys/class/bluetooth couldn't be read: {rfkill['failure']}.",
            ),
            Check(
                nearby_check,
                "skipped",
                "Bluetooth's state couldn't be read, so nearby devices weren't either.",
            ),
        ]
    checks = [Check(radio_check, "ran")]
    if not radios and not adapters:
        checks.append(
            Check(nearby_check, "skipped", "There's no Bluetooth radio to hear anything.")
        )
        return [
            section.finding(
                "recon.bt.radio",
                "bluetooth",
                "info",
                "likely",
                "Neither rfkill nor /sys/class/bluetooth lists a Bluetooth radio.",
                "No Bluetooth radio found",
                "Saw: no Bluetooth radio in rfkill or sysfs.\n"
                "Means: nothing nearby can see or reach this machine over Bluetooth.\n"
                "Do: nothing.",
            )
        ], checks
    blocked = _radio_blocked(data, "bluetooth")
    bluez = bt.get("bluez")
    powered = discoverable = None
    if isinstance(bluez, dict) and not bluez.get("failure"):
        powered = any(a.get("powered") for a in bluez.get("adapters", []))
        discoverable = any(a.get("discoverable") for a in bluez.get("adapters", []))
    if blocked or powered is False:
        state, means = "off", "nothing nearby can see or reach this machine over Bluetooth."
    elif service in ("inactive", "failed"):
        state = "on, but its service isn't running"
        means = "the radio isn't switched off, but with no service using it, nothing can connect."
    elif discoverable:
        state = "on and discoverable"
        means = (
            "anyone nearby can see this machine and its name, and ask to pair. A random Wi-Fi "
            "address doesn't help with that."
        )
    else:
        state = "on"
        means = "devices you've paired can connect. Others can't see it unless it's discoverable."
    findings = [
        section.finding(
            "recon.bt.radio",
            "bluetooth",
            "low" if discoverable and not blocked else "info",
            "certain" if blocked or powered is not None else "likely",
            "Read from rfkill, /sys/class/bluetooth and systemd"
            + (", and the Bluetooth service." if powered is not None else "."),
            f"Bluetooth is {state}",
            f"Saw: {_plural(adapters or len(radios), 'Bluetooth radio')}, "
            f"{'switched off' if blocked else 'not switched off'}. "
            f"Service: {service or 'unknown'}.\n"
            f"Means: {means}\n"
            + (
                "Do: turn discoverable off unless you're pairing. athena overview bluetooth shows "
                "what's paired."
                if discoverable and not blocked
                else "Do: nothing. athena overview bluetooth shows what's paired and connected."
            ),
            *(
                (
                    Action(
                        "hide",
                        "Stop being discoverable",
                        ("bluetoothctl", "discoverable", "off"),
                        "user_change",
                        undo=("bluetoothctl", "discoverable", "on"),
                    ),
                )
                if discoverable and not blocked
                else ()
            ),
        )
    ]
    findings += _keep_off(bt, blocked)
    found, check = _nearby(bt, blocked, bool(data.get("names")))
    return findings + found, checks + [check]


# The commands for keeping Bluetooth off, and for putting it back. Fixed text: nothing read from
# the machine goes into them.
DISABLE = Action(
    "disable",
    "Stop Bluetooth's service now, and at every start",
    ("sudo", "systemctl", "disable", "--now", "bluetooth.service"),
    "system_change",
    needs_root=True,
    undo=("sudo", "systemctl", "enable", "--now", "bluetooth.service"),
)
BLOCK = Action(
    "block",
    "Switch the Bluetooth radio itself off",
    ("rfkill", "block", "bluetooth"),
    "user_change",
    undo=("rfkill", "unblock", "bluetooth"),
)
STOP = Action(
    "stop",
    "Stop Bluetooth's service again",
    ("sudo", "systemctl", "stop", "bluetooth.service"),
    "system_change",
    needs_root=True,
    undo=("sudo", "systemctl", "start", "bluetooth.service"),
)
SCAN_COMMAND = ("athena", "recon", "radio", "--bluetooth-scan")
RESTORE = {"stop_service": STOP, "block_radio": BLOCK}


def _lasts_text(lasts: bool | None) -> str:
    if lasts is True:
        return (
            "Here, systemd-rfkill saves the block and puts it back when the computer starts, so "
            "the radio stays off after a restart."
        )
    if lasts is False:
        return (
            "Here, the kernel's command line has systemd.restore_state=0, so the block is "
            "forgotten at a restart. Disabling the service is what lasts."
        )
    return (
        "Athena couldn't tell whether the block lasts after a restart here. On most systemd "
        "systems it does, since systemd-rfkill saves it."
    )


def _keep_off(bt: dict, blocked: bool) -> list[Finding]:
    """For people who keep Bluetooth off: the two commands that do it, each with its undo.

    Shown when the service is running or starts at boot. Once both are off, there's nothing to
    offer, and the radio finding already says Bluetooth is off.
    """
    service, enabled = bt.get("service", ""), bt.get("enabled", "")
    running = service in ("active", "activating")
    starts = enabled in ("enabled", "enabled-runtime")
    if not running and not starts:
        return []
    actions = [DISABLE] + ([] if blocked else [BLOCK])
    if running and starts:
        now = "running, and starts at boot"
    elif running:
        now = "running, though it won't start at boot"
    else:
        now = "stopped, but starts at boot"
    return [
        section.finding(
            "recon.bt.keep_off",
            "bluetooth:keep_off",
            "info",
            "certain",
            "Read from systemd and rfkill.",
            "To keep Bluetooth off for good",
            f"Saw: Bluetooth's service is {now}. The radio is "
            f"{'switched off' if blocked else 'not switched off'}.\n"
            "Means: if you don't use Bluetooth, turning it off saves a little battery, and nothing "
            "nearby can reach this machine over it. Disabling the service stops it now and at "
            "every start. Blocking the radio with rfkill powers the radio itself down. "
            f"{_lasts_text(bt.get('block_lasts'))} rfkill needs no sudo on most desktops.\n"
            # Each action's undo is shown under its command, so it isn't repeated here.
            "Do: only if you want Bluetooth off, copy these. Each says how to undo it. "
            "To search for devices later without leaving it on, run athena recon radio "
            "--bluetooth-scan. It asks first, and offers to put things back after.",
            *actions,
        )
    ]


PHONE_HELP = (
    "If your phone isn't in the list: phones only answer by name while their Bluetooth "
    "settings screen is open. The rest of the time they send short signals with a made-up "
    "address that changes every 15 minutes or so, often with no name, so Athena can only say "
    '"probably a phone". To find yours, open Bluetooth settings on the phone and keep it open '
    "while Athena searches, hold it near this computer, and try a longer search with --seconds "
    "30. A phone that's asleep may send nothing for a while."
)


def _device_line(device: dict, named: bool) -> str:
    """One device heard, in words: what it probably is, how near, and what else is known."""
    what = bluetooth.KINDS.get(str(device.get("kind")), bluetooth.KINDS["unknown"])
    maker = sanitize(str(device.get("maker") or ""))[:40]
    if maker and maker.lower() not in what.lower():
        what += f" (made by {maker})"
    near = bluetooth.NEARNESS.get(str(device.get("signal")), bluetooth.NEARNESS["unknown"])
    rssi = device.get("rssi")
    signal = f"{near}, {rssi} dBm" if isinstance(rssi, int) and -150 < rssi < 30 else near
    extra = []
    label = sanitize(str(device.get("label") or ""))[:60]
    name = sanitize(str(device.get("name") or ""))[:60] if named else ""
    if label:
        extra.append(f'your "{label}"')
    elif name:
        extra.append(f'named "{name}"')
    if device.get("connected"):
        extra.append("connected")
    elif device.get("paired"):
        extra.append("paired")
    seen = _int(device.get("seen"))
    if seen > 1:
        extra.append(f"in {seen} of your searches")
    elif device.get("seen") == 1:
        extra.append("new to your memory")
    if device.get("address") == "private":
        extra.append("its address changes")
    return f"- {what}: {signal}" + (f"; {', '.join(extra)}" if extra else "")


def _judge_scan(data: dict) -> tuple[list[Finding], list[Check]]:
    """A Bluetooth search a person asked for this time. Only ever here when they did."""
    scan = data.get("scan")
    if scan is None:
        return [], []
    check = section.check_id(NAME, "bluetooth_scan")
    keys = scan.get("restore") if isinstance(scan.get("restore"), list) else []
    restore = [RESTORE[key] for key in keys if isinstance(key, str) and key in RESTORE]
    put_back = (
        "Do: put Bluetooth back as it was before the search, with the commands below."
        if restore
        else "Do: nothing to put back. Bluetooth was already on before the search."
    )
    failure = scan.get("failure")
    if failure:
        why = {
            "no_adapter": "the Bluetooth service has no radio to search with",
            "powered_off": "the Bluetooth radio is powered off in the Bluetooth service. Turn it "
            "on in your desktop's Bluetooth settings, then try again",
            "busy": "the radio was busy, maybe already searching for something else",
            "no_service": "the Bluetooth service didn't answer",
        }.get(str(failure), "the Bluetooth service refused or didn't answer")
        return [
            section.finding(
                "recon.bt.scan",
                "bluetooth:scan",
                "info",
                "certain",
                "Asked the Bluetooth service over D-Bus.",
                "The Bluetooth search didn't run",
                f"Saw: no search was made: {why}.\n"
                "Means: this says nothing about what's near you.\n" + put_back,
                *restore,
            )
        ], [Check(check, "failed", f"The Bluetooth search didn't run: {why}.")]
    seconds = _int(scan.get("seconds"))
    heard, new = _int(scan.get("heard")), _int(scan.get("new"))
    paired = _int(scan.get("paired_nearby"))
    named = bool(data.get("names"))
    devices = [d for d in scan.get("devices") or [] if isinstance(d, dict)][:100]
    kinds: dict[str, int] = {}
    for device in devices:
        code = str(device.get("kind") or "unknown")
        kinds[code] = kinds.get(code, 0) + 1
    phones = sum(1 for d in devices if str(d.get("kind")) in bluetooth.PHONE_LIKE)
    unnamed = sum(1 for d in devices if not d.get("named"))
    lines = [
        f"Saw: in a {seconds}-second search, {heard} unpaired device{'s' if heard != 1 else ''} "
        f"answered ({new} not heard before), and {paired} of your paired ones. "
        f"{_plural(phones, 'of them looks', 'of them look')} like a phone, and "
        f"{unnamed} sent no name.",
    ]
    if scan.get("filtered") is False:
        lines.append(
            "The Bluetooth service didn't accept a search filter, so it only listed devices "
            "that say they're discoverable. Phones usually don't, so fewer were heard."
        )
    if devices:
        lines.append(f"Heard, strongest signal first. {bluetooth.NEARNESS_HELP}")
        lines += [_device_line(d, named) for d in devices[:40]]
        if len(devices) > 40:
            lines.append(f"- and {len(devices) - 40} more, farther away")
    lines.append(
        "Means: phones, headphones, watches, TVs and other gadgets near you answer a search. "
        "What each one is comes from what it sends about itself, so it's a guess. "
        + (
            "Names are shown this once and not kept, unless remembering is on."
            if named
            else "Names are left out unless you pass --names."
        )
        + " Athena can't spot a tracker following you, like an AirTag: that needs a history of "
        "places, which it never keeps. Your phone has a feature for that."
    )
    lines.append(PHONE_HELP)
    if scan.get("stopped") is False:
        lines.append(
            "The service didn't confirm the search stopped. It ends anyway once Athena "
            "disconnects, which it has."
        )
    lines.append(put_back)
    evidence = [_metric("scan_heard", heard), _metric("scan_new", new)]
    evidence += [_metric(f"kind_{code}", count) for code, count in sorted(kinds.items())]
    findings = [
        section.finding(
            "recon.bt.scan",
            "bluetooth:scan",
            "info",
            "certain",
            "A search you asked for, through the Bluetooth service over D-Bus.",
            f"Bluetooth search: {heard} device{'s' if heard != 1 else ''} answered",
            "\n".join(lines),
            *restore,
            evidence=tuple(evidence),
            external=named or any(d.get("label") for d in devices),
        )
    ]
    checks = [Check(check, "ran")]
    if isinstance(scan.get("memory"), dict):
        findings.append(memory_finding(scan["memory"], after_search=True))
    elif scan.get("memory_error"):
        checks.append(
            Check(
                section.check_id(NAME, "bluetooth_memory"),
                "failed",
                "Remembering is on, but this search couldn't be added to your Bluetooth "
                f"memory: {sanitize(str(scan['memory_error']))[:200]}",
            )
        )
    return findings, checks


MEMORY_NOTE = (
    "Phones change their Bluetooth address every 15 minutes or so, so one phone can show as "
    "several devices. Athena groups them by a name or a pattern in what they send, and marks "
    'that "possibly the same device". A fixed address is the same device for sure.'
)


def _memory_line(device: dict, recent: int) -> str:
    shown = sanitize(str(device.get("shown") or ""))[:60]
    what = bluetooth.KINDS.get(str(device.get("kind")), bluetooth.KINDS["unknown"])
    head = f'"{shown}", {what}' if shown else what[0].upper() + what[1:]
    parts = [f"{device.get('id')}: {head}"]
    searches = _int(device.get("searches"))
    parts.append(f"seen in {_int(device.get('recent'))} of the last {recent} searches")
    if searches > _int(device.get("recent")):
        parts.append(f"{searches} in all")
    if device.get("new"):
        parts.append("new this time")
    elif not device.get("now"):
        parts.append("seen before, not now")
    near = bluetooth.NEARNESS.get(str(device.get("signal")), "")
    if near and device.get("signal") != "unknown":
        parts.append(f"strongest {near}")
    last = sanitize(str(device.get("last_seen") or ""))[:20]
    if last:
        parts.append(f"last seen {last}")
    if device.get("grouping") == "possible":
        parts.append("possibly the same device each time")
    elif device.get("how") == "private":
        parts.append("its address changes")
    return "- " + ", ".join(parts)


def memory_finding(memory: dict, after_search: bool = False) -> Finding:
    """Your Bluetooth memory: what's been nearby for more than one search, new, and missing.

    Names show here without --names: it's the owner's own memory, and they turned it on.
    """
    searches, recent = _int(memory.get("searches")), _int(memory.get("recent"))
    devices = [d for d in memory.get("devices") or [] if isinstance(d, dict)]
    again = [d for d in devices if _int(d.get("searches")) > 1]
    lines = [
        f"Saw: your Bluetooth memory holds {_plural(len(devices), 'device')} from "
        f"{_plural(searches, 'search', 'searches')}. "
        f"{_plural(len(again), 'has', 'have')} been nearby in more than one search."
        + (
            f" This time: {_int(memory.get('new'))} new, {_int(memory.get('again'))} seen "
            f"before, and {_int(memory.get('missing'))} seen before but not now."
            if after_search
            else ""
        )
    ]
    if again:
        lines.append("Nearby in more than one search:")
        lines += [_memory_line(d, recent) for d in again[:40]]
    once = [d for d in devices if _int(d.get("searches")) <= 1]
    if once and not after_search:
        lines.append("Seen in one search only:")
        lines += [_memory_line(d, recent) for d in once[:40]]
    elif once:
        lines.append(
            f"{_plural(len(once), 'other device was', 'other devices were')} seen in one "
            "search only. athena recon radio devices lists them all."
        )
    lines.append(
        "Means: devices that keep showing up are probably your own, your household's or your "
        "neighbours'. " + MEMORY_NOTE + " Athena keeps no place, so it can't tell whether "
        "something follows you around."
    )
    lines.append(
        "Do: name your own devices so they're easy to spot, like athena recon radio name d1 "
        '"My phone". Forget one with athena recon radio forget d1, or everything with '
        "athena recon radio forget --all. athena recon radio remember off stops remembering."
    )
    return section.finding(
        "recon.bt.memory",
        "bluetooth:memory",
        "info",
        "likely",
        "Your Bluetooth memory, kept because you turned remembering on.",
        f"Bluetooth memory: {_plural(len(again), 'device')} nearby in more than one search",
        "\n".join(lines),
        Action(
            "devices",
            "See every device in your memory",
            ("athena", "recon", "radio", "devices"),
            "read_only",
        ),
        evidence=(
            _metric("memory_devices", len(devices)),
            _metric("memory_again", len(again)),
        ),
        external=True,
    )


def bluetooth_graph(data: dict) -> dict:
    """The last Bluetooth search as a graph, for a map: this machine's adapter and each device.

    `data` is the radio section's snapshot. Without a search in it, the graph has only the
    adapter. Nodes and edges are plain JSON:

    - node: `id`, `type` ("adapter" or "device"), `label`, and for devices `kind`, `kind_text`,
      `maker`, `signal` ("near", "room", "far" or "unknown"), `rssi` (dBm or None), `seen`
      (searches it was in, from the memory, or None when remembering is off), `address`
      ("public", "static", "private" or "unknown") and `new`.
    - edge: `source`, `target` and `link`: "connected", "paired" or "nearby" (only heard).

    No hardware address is ever in it. A device's label is the owner's own name for it, or,
    only when names were asked for, the name it sent.
    """
    scan = data.get("scan") if isinstance(data, dict) else None
    graph: dict = {
        "nodes": [{"id": "adapter", "type": "adapter", "label": "This computer's Bluetooth"}],
        "edges": [],
        "searched": isinstance(scan, dict) and not scan.get("failure"),
    }
    if not graph["searched"]:
        return graph
    named = bool(data.get("names"))
    for number, device in enumerate(d for d in scan.get("devices") or [] if isinstance(d, dict)):
        code = str(device.get("kind") or "unknown")
        code = code if code in bluetooth.KINDS else "unknown"
        label = own = sanitize(str(device.get("label") or ""))[:60]
        if not label and named:
            label = sanitize(str(device.get("name") or ""))[:60]
        rssi = device.get("rssi")
        seen = device.get("seen")
        node_id = f"bt{number + 1}"
        graph["nodes"].append(
            {
                "id": node_id,
                "type": "device",
                "label": label or bluetooth.KINDS[code].removeprefix("probably "),
                "own_label": own,
                "kind": code,
                "kind_text": bluetooth.KINDS[code],
                "maker": sanitize(str(device.get("maker") or ""))[:40],
                "signal": bluetooth.nearness(rssi if isinstance(rssi, int) else None),
                "rssi": rssi if isinstance(rssi, int) and not isinstance(rssi, bool) else None,
                "seen": seen if isinstance(seen, int) and not isinstance(seen, bool) else None,
                "address": str(device.get("address") or "unknown"),
                "new": bool(device.get("new")),
            }
        )
        link = (
            "connected"
            if device.get("connected")
            else "paired"
            if device.get("paired")
            else "nearby"
        )
        graph["edges"].append({"source": "adapter", "target": node_id, "link": link})
    return graph


def bluetooth_memory_graph(memory: dict, names: bool = False) -> dict:
    """The owner's Bluetooth memory as the same kind of graph, without searching.

    `memory` is `bluetooth.summary(...)`. The memory doesn't know what's paired or connected, so
    every edge's link is "remembered". `seen` is how many searches a device was in, `signal` its
    strongest, and `now` whether it was in the latest search. A device's label is the owner's
    own name for it; the name it sent shows only with `names`, as on the CLI. No address of any
    kind is in the memory's summary, so none can reach the graph.
    """
    graph: dict = {
        "nodes": [{"id": "adapter", "type": "adapter", "label": "This computer's Bluetooth"}],
        "edges": [],
        "searched": False,
        "from_memory": True,
        "searches": _int(memory.get("searches")) if isinstance(memory, dict) else 0,
    }
    devices = memory.get("devices") if isinstance(memory, dict) else None
    for number, device in enumerate(d for d in devices or [] if isinstance(d, dict)):
        code = str(device.get("kind") or "unknown")
        code = code if code in bluetooth.KINDS else "unknown"
        shown = sanitize(str(device.get("shown") or ""))[:60]
        own = shown if device.get("labelled") else ""
        label = own or (shown if names else "")
        strongest = device.get("strongest")
        rssi = strongest if isinstance(strongest, int) and not isinstance(strongest, bool) else None
        node_id = f"bt{number + 1}"
        graph["nodes"].append(
            {
                "id": node_id,
                "type": "device",
                "label": label or bluetooth.KINDS[code].removeprefix("probably "),
                "own_label": own,
                "kind": code,
                "kind_text": bluetooth.KINDS[code],
                "maker": sanitize(str(device.get("maker") or ""))[:40],
                "signal": bluetooth.nearness(rssi),
                "rssi": rssi,
                "seen": _int(device.get("searches")),
                "address": str(device.get("how") or "unknown")[:10],
                "new": bool(device.get("new")),
                "now": bool(device.get("now")),
                "last_seen": sanitize(str(device.get("last_seen") or ""))[:20],
                "grouping": str(device.get("grouping") or "single")[:10],
            }
        )
        graph["edges"].append({"source": "adapter", "target": node_id, "link": "remembered"})
    return graph


def _int(value) -> int:
    ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 100_000
    return value if ok else 0


def _nearby(bt: dict, blocked: bool, named: bool) -> tuple[list[Finding], Check]:
    check = section.check_id(NAME, "bluetooth_nearby")
    service = bt.get("service", "")
    bluez = bt.get("bluez")
    if blocked:
        return [], Check(check, "skipped", "Bluetooth is off, so it hears nothing nearby.")
    if service != "active" or bluez is None:
        why = {
            "missing_program": "systemctl isn't here",
            "timeout": "systemd didn't answer in time",
        }.get(service, f"the Bluetooth service is {service or 'in an unknown state'}")
        return [], Check(
            check,
            "skipped",
            f"Nearby Bluetooth devices weren't read: {why}, and Athena only asks it when it's "
            "already running. This says nothing about what's near you. To search now, run "
            "athena recon radio --bluetooth-scan. It asks first, says what to start, and "
            "offers to put things back after.",
        )
    if bluez.get("failure"):
        return [], Check(
            check,
            "failed",
            f"The Bluetooth service didn't answer: {bluez['failure']}. This says nothing about "
            "what's near you.",
        )
    heard, recent = int(bluez.get("heard", 0)), int(bluez.get("recent", 0))
    paired, connected = int(bluez.get("paired", 0)), int(bluez.get("connected", 0))
    lines = [
        f"Saw: the Bluetooth service remembers {heard} unpaired device{'s' if heard != 1 else ''}"
        f" it heard ({recent} recently), and {paired} paired, {connected} connected. Athena "
        "didn't search, since that transmits, so this is from earlier searches.",
        "Means: phones, headphones and watches near you announce themselves. Athena can't spot "
        "a tracker following you, like an AirTag: that needs a history of places, which it never "
        "keeps. Your phone has a feature for that (Find My on iPhone, unknown tracker alerts on "
        "Android).",
        "Do: for a fresh list, search with Athena. It asks first, transmits for 20 seconds, "
        "and keeps nothing unless you turned remembering on.",
    ]
    if named and bluez.get("names"):
        lines.append("Heard, shown this once and not kept: " + ", ".join(bluez["names"]))
    return [
        section.finding(
            "recon.bt.nearby",
            "bluetooth:nearby",
            "info",
            "likely",
            "Read from the Bluetooth service's cache, without a search.",
            f"{heard} Bluetooth device{'s' if heard != 1 else ''} heard nearby",
            "\n".join(lines),
            # Not read-only: a search transmits, so it's never marked safe to run.
            Action("scan", "Search for 20 seconds, after you say yes", SCAN_COMMAND, "user_change"),
            evidence=(_metric("heard", heard), _metric("recent", recent)),
            external=named,
        )
    ], Check(check, "ran")


def _reveals() -> Finding:
    """Section 6.3, and the legal line, said once."""
    return section.finding(
        "recon.radio.reveals",
        "radio:privacy",
        "info",
        "certain",
        "A fixed note, true of every machine with a radio.",
        "What your radios say about you",
        "Saw: everything in this section is something any radio near you can hear too.\n"
        "Means: nearby network names can say which shops, homes and businesses are near. Your "
        "saved networks say where you've been. Anyone nearby can see your laptop's Wi-Fi, and its "
        "Bluetooth while it's on. A random Wi-Fi address helps with the first, but not with a "
        "discoverable Bluetooth radio.\n"
        "Do: listen, as Athena does unless you ask it to search. Hearing network names is how "
        "all Wi-Fi works, but "
        "capturing what other people send is a crime in many countries, such as under section 48 "
        "of the UK's Wireless Telegraphy Act 2006. Athena isn't a lawyer.",
    )


# ---- The page's card. Pure.


def _value(findings: list[Finding], rule: str, name: str):
    for finding in findings:
        if finding.rule == rule:
            for item in finding.evidence:
                if item.name == name:
                    return item.value
    return None


def card(findings: list[Finding], checks: list[Check]) -> list[str]:
    if any(check.id == section.check_id(NAME) for check in checks):
        return ["Not looked at yet", "Wi-Fi and Bluetooth near you"]
    rules = {finding.rule: finding for finding in findings}
    lines = []
    wifi_ran = any(c.id == section.check_id(NAME, "wifi") and c.status == "ran" for c in checks)
    count = _value(findings, "recon.wifi.summary", "networks")
    if not wifi_ran:
        lines.append("Wi-Fi: couldn't read")
    elif (
        rules.get("recon.wifi.summary")
        and rules["recon.wifi.summary"].title == "Wi-Fi is switched off"
    ):
        lines.append("Wi-Fi is off")
    else:
        shown = _value(findings, "recon.wifi.summary", "names_shown")
        lines.append(f"{count} networks near you" + (", names shown" if shown else ". n: names"))
    yours = rules.get("recon.wifi.yours")
    if yours and yours.title != "Not on Wi-Fi":
        text = yours.title.removeprefix("Your Wi-Fi: ").split(" (")[0]
        extra = [
            w
            for r, w in (("recon.wifi.twin", "twin"), ("recon.wifi.crowded", "crowded"))
            if r in rules
        ]
        lines.append("Yours: " + ", ".join([text, *extra]))
    elif yours:
        lines.append("Not on Wi-Fi")
    bt = rules.get("recon.bt.radio")
    nearby = _value(findings, "recon.bt.nearby", "heard")
    answered = _value(findings, "recon.bt.scan", "scan_heard")
    # The page's hidden `b` key is named here, so the footer keeps room for q Quit.
    hint = ". b: search"
    if bt is None:
        lines.append("Bluetooth: couldn't check")
    elif answered is not None:
        lines.append(f"Bluetooth: {answered} answered{hint}")
    elif nearby is not None:
        lines.append(f"Bluetooth: {nearby} heard{hint}")
    elif bt.title == "No Bluetooth radio found":
        lines.append("No Bluetooth")
    else:
        lines.append(bt.title.replace("Bluetooth is ", "Bluetooth: ").split(",")[0] + hint)
    return lines[:3]
