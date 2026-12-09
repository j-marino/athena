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
from athena.domains.recon import section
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
_OUI_LINE = re.compile(r"^([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})\s+\(hex\)\s+(.+)$")
_LIST_COMMAND = ("nmcli", "-f", "IN-USE,SSID,SECURITY,SIGNAL,CHAN", "device", "wifi", "list")
_LIST = Action(
    "list", "See the list yourself, without a rescan", (*_LIST_COMMAND, "--rescan", "no")
)


# ---- Collecting. The only part that reads the machine.


def collect(
    names: bool = False, sys_root: Path | None = None, oui_file: Path | None = None
) -> dict:
    """Read what's around. Without `names`, nothing here can say who or where anyone is."""
    return {
        "names": bool(names),
        "wifi": _collect_wifi(names, oui_file or OUI_FILE),
        "saved": _collect_saved(),
        "address": _collect_address(sys_root or SYS_ROOT),
        "bluetooth": _collect_bluetooth(names, sys_root or SYS_ROOT),
    }


def _failure(result: probe.ProbeResult) -> str:
    if result.ok:
        return ""
    if result.failure == "failed" and result.exit_code is not None:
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


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'s' if count != 1 else ''}"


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
    for judge_part in (_judge_wifi, _judge_saved, _judge_address, _judge_bluetooth):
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
    found, check = _nearby(bt, blocked, bool(data.get("names")))
    return findings + found, checks + [check]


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
            "already running. This says nothing about what's near you. To check yourself, "
            "start it (systemctl start bluetooth, which may switch the radio on) and run "
            "athena recon radio again.",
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
        "Do: for a fresh list, search yourself. It transmits, and takes 10 seconds.",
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
            Action(
                "scan",
                "Search for 10 seconds (transmits)",
                ("bluetoothctl", "--timeout", "10", "scan", "on"),
                "user_change",
            ),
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
        "Do: only listen, as Athena does. Hearing network names is how all Wi-Fi works, but "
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
    if bt is None:
        lines.append("Bluetooth: couldn't check")
    elif nearby is not None:
        lines.append(f"Bluetooth: {nearby} heard")
    else:
        lines.append(
            bt.title.replace("Bluetooth is ", "Bluetooth: ")
            .split(",")[0]
            .replace("No Bluetooth radio found", "No Bluetooth")
        )
    return lines[:3]
