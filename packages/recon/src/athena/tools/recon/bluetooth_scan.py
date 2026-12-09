"""The Bluetooth search: the only code in recon that makes a radio transmit.

It runs only when a person asks for it that time (`athena recon radio --bluetooth-scan`, or `b` on
the Recon page after saying yes). It's never in `athena recon` with no option, and never in the
background job. Each run:

1. Reads the state before: whether Bluetooth's service is running, and whether the radio is
   blocked by rfkill. These are reads through `safety.probe`'s fixed list.
2. If the service is stopped or the radio blocked, it gives the person the commands to fix that,
   and runs neither. `sudo systemctl start` needs root, which Athena never uses (decision 56). It
   doesn't run `systemctl start` as you and let polkit ask either: a password prompt from a tool
   that only listens is the kind of thing people learn to click through, and a person typing
   the command knows exactly what they agreed to.
3. Searches through BlueZ's D-Bus API, over one connection held for the whole search:
   `StartDiscovery`, a short wait, `GetManagedObjects`, then `StopDiscovery` in a `finally`, so it
   stops on Ctrl-C or an error too. BlueZ also ends a search when the connection that started it
   closes, so even a killed Athena can't leave it running. `busctl call` can't do this: each call
   is its own connection, so BlueZ would stop the search the moment `StartDiscovery` returned.
   Never `bluetoothctl`, which can hang for minutes.
4. Reads the state again, and says which commands put things back as they were. Only that run's
   before-state is remembered, in memory.

What's kept from the search is counts. With `names`, it's also each device's name and its maker
(from `oui.txt`, for addresses that aren't random). Hardware addresses are never kept or shown.
Nothing is saved: `--save-snapshot` is refused with a search.
"""

import re
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass

from athena.core.parsing import json_or
from athena.core.sanitize import sanitize
from athena.domains.recon import radio
from athena.safety import probe

BLUEZ = "org.bluez"
ADAPTER = "org.bluez.Adapter1"
DEVICE = "org.bluez.Device1"
OBJECTS = "org.freedesktop.DBus.ObjectManager"
DEFAULT_SECONDS = 10
MIN_SECONDS, MAX_SECONDS = 3, 30
CALL_TIMEOUT = 5.0
MAX_DEVICES = 500
MAX_NAME = 60
_ADAPTER_PATH = re.compile(r"^/org/bluez/hci[0-9]{1,3}$")
_ADDRESS = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

START = ("sudo", "systemctl", "start", "bluetooth.service")
UNBLOCK = ("rfkill", "unblock", "bluetooth")
WHAT = (
    "This searches for Bluetooth devices near you for {seconds} seconds. A search transmits: "
    "this computer calls out, and devices nearby answer. It needs Bluetooth's service running "
    "and the radio switched on. Only counts are shown, names only with --names, and nothing is "
    "kept. Afterwards, Athena offers commands to put Bluetooth back as it was."
)
WHAT_PAGE = (
    "This searches for Bluetooth devices near you for {seconds} seconds. A search transmits: "
    "this computer calls out, and devices nearby answer. Only counts are shown, names only with "
    "n, and nothing is kept. Afterwards, Athena offers commands to put Bluetooth back as it was."
)


class BusError(Exception):
    """D-Bus refused a call, or didn't answer. `name` is its error name, if it gave one."""

    def __init__(self, name: str = "") -> None:
        super().__init__(name or "no answer")
        self.name = name


@dataclass(frozen=True)
class State:
    """Bluetooth before or after a search: only what's needed to put it back."""

    service: str  # active, inactive, failed, or why it couldn't be read
    radio: bool  # rfkill lists a Bluetooth radio
    soft_blocked: bool
    hard_blocked: bool
    readable: bool = True

    @property
    def running(self) -> bool:
        return self.service == "active"


def read_state() -> State:
    """Read only, through the probe list: the service's state and rfkill's."""
    service = probe.run(radio.BT_SERVICE)
    word = service.stdout.strip()
    if service.failure in ("missing_program", "timeout"):
        word = service.failure
    elif word not in ("active", "inactive", "failed", "activating", "deactivating"):
        word = "unknown"
    result = probe.run(radio.RFKILL)
    devices = json_or(result.stdout, {}) if result.ok else {}
    devices = devices.get("rfkilldevices", []) if isinstance(devices, dict) else []
    ours = [d for d in devices if isinstance(d, dict) and d.get("type") == "bluetooth"]
    return State(
        service=word,
        radio=bool(ours),
        soft_blocked=any(d.get("soft") == "blocked" for d in ours),
        hard_blocked=any(d.get("hard") == "blocked" for d in ours),
        readable=result.ok,
    )


@dataclass(frozen=True)
class Step:
    """Something the person does first, by copying. Athena never runs it."""

    argv: tuple[str, ...]
    why: str


def first_steps(state: State) -> list[Step]:
    """What has to happen before a search can run, as commands for the person."""
    steps = []
    if not state.running:
        steps.append(
            Step(
                START,
                "Starts Bluetooth's service until the next restart. It needs your password. "
                "It doesn't make it start at boot.",
            )
        )
    if state.soft_blocked:
        steps.append(Step(UNBLOCK, "Switches the Bluetooth radio on. No sudo needed."))
    return steps


def cannot(state: State) -> str:
    """Why no search is possible at all, whatever the person runs. Empty if one is."""
    if not state.readable:
        return "Athena couldn't read rfkill, so it can't tell whether there's a Bluetooth radio."
    if not state.radio:
        return "There's no Bluetooth radio here."
    if state.hard_blocked:
        return (
            "The Bluetooth radio is switched off by a hardware switch or a key (rfkill says "
            "hard blocked). Turn it on there first."
        )
    if state.service in ("missing_program", "timeout", "unknown"):
        return "Athena couldn't read whether Bluetooth's service is running."
    return ""


def restore(before: State, after: State) -> list[str]:
    """Which things to put back: keys for radio's fixed commands, never commands built here."""
    keys = []
    if not before.running and after.running:
        keys.append("stop_service")
    if before.soft_blocked and not after.soft_blocked:
        keys.append("block_radio")
    return keys


# ---- D-Bus. One connection, held for the whole search.


class Bus(AbstractContextManager):
    """BlueZ on the system bus, through jeepney. Only the three calls the search needs."""

    def __init__(self) -> None:
        from jeepney.io.blocking import open_dbus_connection

        try:
            self._connection = open_dbus_connection(bus="SYSTEM")
        except (OSError, ValueError) as exc:
            raise BusError("connect") from exc

    def call(self, path: str, interface: str, member: str) -> tuple:
        from jeepney import DBusAddress, HeaderFields, MessageType, new_method_call

        message = new_method_call(DBusAddress(path, bus_name=BLUEZ, interface=interface), member)
        try:
            reply = self._connection.send_and_get_reply(message, timeout=CALL_TIMEOUT)
        except (OSError, TimeoutError) as exc:
            raise BusError("timeout") from exc
        if reply.header.message_type == MessageType.error:
            raise BusError(str(reply.header.fields.get(HeaderFields.error_name, "")))
        return reply.body

    def __exit__(self, *exc) -> None:
        # Closing the connection also ends any search it started: BlueZ watches for that.
        self._connection.close()


def _value(properties: dict, name: str):
    """A property's value. jeepney gives variants as (signature, value) pairs."""
    item = properties.get(name)
    return item[1] if isinstance(item, tuple) and len(item) == 2 else None


def _objects(bus) -> dict:
    body = bus.call("/", OBJECTS, "GetManagedObjects")
    objects = body[0] if body else {}
    return objects if isinstance(objects, dict) else {}


def _adapter(objects: dict) -> tuple[str, dict]:
    for path in sorted(objects):
        interfaces = objects[path]
        if _ADAPTER_PATH.fullmatch(str(path)) and isinstance(interfaces, dict):
            properties = interfaces.get(ADAPTER)
            if isinstance(properties, dict):
                return str(path), properties
    return "", {}


def _devices(objects: dict, adapter: str) -> dict[str, dict]:
    found = {}
    for path, interfaces in objects.items():
        if not str(path).startswith(adapter + "/") or not isinstance(interfaces, dict):
            continue
        properties = interfaces.get(DEVICE)
        if isinstance(properties, dict):
            found[str(path)] = properties
        if len(found) >= MAX_DEVICES:
            break
    return found


def _wait(seconds: int, sleep: Callable[[float], None], cancel: Callable[[], bool]) -> None:
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0 and not cancel():
        sleep(min(0.25, left))


def _failure(error: BusError) -> str:
    if error.name.endswith(".NotReady"):
        return "powered_off"
    if error.name.endswith(".InProgress"):
        return "busy"
    if error.name in ("connect", "timeout") or "ServiceUnknown" in error.name:
        return "no_service"
    return "refused"


def scan(
    seconds: int = DEFAULT_SECONDS,
    names: bool = False,
    connect: Callable[[], AbstractContextManager] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    cancel: Callable[[], bool] = lambda: False,
) -> dict:
    """Search for `seconds`, then stop. Returns counts, and names and makers with `names`.

    Discovery is stopped in a `finally`, so Ctrl-C (KeyboardInterrupt) or an error still stops
    it, and then goes on up to the caller.
    """
    seconds = max(MIN_SECONDS, min(MAX_SECONDS, int(seconds)))
    result: dict = {"failure": "", "seconds": seconds, "stopped": True}
    try:
        with (connect or Bus)() as bus:
            before = _objects(bus)
            adapter, properties = _adapter(before)
            if not adapter:
                return {**result, "failure": "no_adapter"}
            if _value(properties, "Powered") is not True:
                return {**result, "failure": "powered_off"}
            known = set(_devices(before, adapter))
            bus.call(adapter, ADAPTER, "StartDiscovery")
            try:
                _wait(seconds, sleep, cancel)
                after = _devices(_objects(bus), adapter)
            finally:
                try:
                    bus.call(adapter, ADAPTER, "StopDiscovery")
                except BusError:
                    # It ends anyway when this connection closes, just below.
                    result["stopped"] = False
    except BusError as error:
        return {**result, "failure": _failure(error)}
    return {**result, **_counted(after, known, names)}


def _counted(devices: dict[str, dict], known: set[str], names: bool) -> dict:
    """Counts of what answered. A device answered if BlueZ has a signal strength for it."""
    answered = {path: d for path, d in devices.items() if isinstance(_value(d, "RSSI"), int)}
    strangers = {path: d for path, d in answered.items() if _value(d, "Paired") is not True}
    counts = {
        "heard": len(strangers),
        "new": sum(1 for path in strangers if path not in known),
        "paired_nearby": len(answered) - len(strangers),
    }
    if not names:
        return counts
    public = set()
    for device in strangers.values():
        address = _value(device, "Address")
        if (
            isinstance(address, str)
            and _ADDRESS.fullmatch(address)
            and _value(device, "AddressType") == "public"
        ):
            public.add(address)
    makers = radio.makers(public)
    listed = []
    for device in strangers.values():
        name = _value(device, "Alias") or _value(device, "Name") or ""
        address = _value(device, "Address")
        maker = radio.maker_of(address, makers) if address in public else ""
        # BlueZ makes up an alias from the address when a device has no name. That's an
        # address, so it's dropped.
        name = "" if not isinstance(name, str) or _looks_like_address(name) else name
        listed.append(
            {"name": " ".join(sanitize(name).split())[:MAX_NAME], "maker": sanitize(maker)[:60]}
        )
    return {**counts, "names": listed}


def _looks_like_address(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}", text.strip()))
