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
   `SetDiscoveryFilter`, `StartDiscovery`, listening for BlueZ's signals while it runs,
   `GetManagedObjects`, then `StopDiscovery` in a `finally`, so it stops on Ctrl-C or an error
   too. BlueZ also ends a search, and drops the filter, when the connection that started it
   closes, so even a killed Athena can't leave it running. `busctl call` can't do this: each call
   is its own connection, so BlueZ would stop the search the moment `StartDiscovery` returned.
   Never `bluetoothctl`, which can hang for minutes.
4. Reads the state again, and says which commands put things back as they were. Only that run's
   before-state is remembered, in memory.

**Why the filter and the signals.** Without a filter, BlueZ only makes a device for a Bluetooth
Low Energy advert that says it's discoverable. Phones almost never do: outside their Bluetooth
settings screen they send short adverts with a random address that changes every 15 minutes or so,
and no discoverable flag. Tried on the owner's adapter (BlueZ 5.88), 15 seconds without a filter
heard 9 devices and with `Transport: auto` heard 23. `DuplicateData` makes BlueZ report every
advert, so the signal strength stays fresh. BlueZ also forgets a device it hasn't heard for 30
seconds, so in a long search a device heard early may be gone by the end. Listening to
`InterfacesAdded` and `PropertiesChanged` while it runs keeps everything heard.

What's shown by default is counts, and each device's kind and rough signal, without names or
addresses. With `names`, each device's name and maker too. Hardware addresses are only ever passed
on, as `sightings`, when the owner turned on remembering (`bluetooth_memory.py`), and are never
in the result the report sees.
"""

import re
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass

from athena.core.parsing import json_or
from athena.core.sanitize import sanitize
from athena.domains.recon import bluetooth, radio
from athena.safety import probe

BLUEZ = "org.bluez"
ADAPTER = "org.bluez.Adapter1"
DEVICE = "org.bluez.Device1"
OBJECTS = "org.freedesktop.DBus.ObjectManager"
PROPERTIES = "org.freedesktop.DBus.Properties"
DEFAULT_SECONDS = 20
MIN_SECONDS, MAX_SECONDS = 3, 60
CALL_TIMEOUT = 5.0
MAX_DEVICES = 500
MAX_SIGNALS = 100_000
MAX_NAME = 60
# Interleaved classic and Low Energy discovery, reporting every advert so RSSI stays fresh.
FILTER = {"Transport": ("s", "auto"), "DuplicateData": ("b", True)}
_ADAPTER_PATH = re.compile(r"^/org/bluez/hci[0-9]{1,3}$")
_ADDRESS = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

START = ("sudo", "systemctl", "start", "bluetooth.service")
UNBLOCK = ("rfkill", "unblock", "bluetooth")


def describe(seconds: int, page: bool = False, remember: bool = False) -> str:
    """What the search does, said before asking. Remembering changes what's kept."""
    names = "n" if page else "--names"
    kept = (
        "Remembering is on, so each device's address, name and kind are kept in your Bluetooth "
        "memory, never where you are."
        if remember
        else "Nothing is kept."
    )
    service = "" if page else (" It needs Bluetooth's service running and the radio switched on.")
    return (
        f"This searches for Bluetooth devices near you for {seconds} seconds. A search transmits: "
        f"this computer calls out, and devices nearby answer.{service} Kinds and signal "
        f"strength are shown, names only with {names}. {kept} Afterwards, Athena offers "
        "commands to put Bluetooth back as it was."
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
    """BlueZ on the system bus, through jeepney: method calls, and BlueZ's signals."""

    def __init__(self) -> None:
        from jeepney.io.blocking import open_dbus_connection

        try:
            self._connection = open_dbus_connection(bus="SYSTEM")
        except (OSError, ValueError) as exc:
            raise BusError("connect") from exc
        self._queue = None

    def call(
        self, path: str, interface: str, member: str, signature: str | None = None, body=()
    ) -> tuple:
        from jeepney import DBusAddress, HeaderFields, MessageType, new_method_call

        address = DBusAddress(path, bus_name=BLUEZ, interface=interface)
        message = new_method_call(address, member, signature, body)
        try:
            reply = self._connection.send_and_get_reply(message, timeout=CALL_TIMEOUT)
        except (OSError, TimeoutError) as exc:
            raise BusError("timeout") from exc
        if reply.header.message_type == MessageType.error:
            raise BusError(str(reply.header.fields.get(HeaderFields.error_name, "")))
        return reply.body

    def watch(self) -> None:
        """Ask the bus for BlueZ's device signals, and keep them in a queue as they arrive."""
        from collections import deque

        from jeepney import MatchRule, message_bus
        from jeepney.io.blocking import Proxy

        self._queue = deque(maxlen=10_000)
        bus = Proxy(message_bus, self._connection, timeout=CALL_TIMEOUT)
        for interface, member, namespace in (
            (OBJECTS, "InterfacesAdded", None),
            (PROPERTIES, "PropertiesChanged", "/org/bluez"),
        ):
            rule = MatchRule(
                type="signal",
                sender=BLUEZ,
                interface=interface,
                member=member,
                path_namespace=namespace,
            )
            try:
                bus.AddMatch(rule)
            except Exception as exc:  # jeepney raises its own error type for a refusal
                raise BusError("watch") from exc
            # The bus delivers them from BlueZ's unique name, not "org.bluez", so the local
            # filter matches on the interface and member only. The bus already checked the
            # sender for us.
            local = MatchRule(type="signal", interface=interface, member=member)
            self._connection.filter(local, queue=self._queue)

    def signals(self, timeout: float) -> list[tuple[str, str, tuple]]:
        """Signals that arrived, waiting up to `timeout` for one: (path, member, body)."""
        from jeepney import HeaderFields

        if self._queue is None:
            time.sleep(timeout)
            return []
        try:
            self._connection.recv_messages(timeout=timeout)
        except TimeoutError:
            pass
        except OSError as exc:
            raise BusError("timeout") from exc
        found = []
        while self._queue:
            message = self._queue.popleft()
            fields = message.header.fields
            found.append(
                (
                    str(fields.get(HeaderFields.path, "")),
                    str(fields.get(HeaderFields.member, "")),
                    message.body,
                )
            )
        return found

    def __exit__(self, *exc) -> None:
        # Closing the connection also ends any search it started, and drops its filter.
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
            found[str(path)] = dict(properties)
        if len(found) >= MAX_DEVICES:
            break
    return found


class Heard:
    """Every device heard during one search, merged from signals and the final object list.

    The strongest RSSI is kept, since a signal can drop between adverts.
    """

    def __init__(self, adapter: str) -> None:
        self.adapter = adapter
        self.devices: dict[str, dict] = {}
        self.strongest: dict[str, int] = {}
        self.signals = 0

    def _merge(self, path: str, properties: dict) -> None:
        if not path.startswith(self.adapter + "/") or not isinstance(properties, dict):
            return
        if path not in self.devices and len(self.devices) >= MAX_DEVICES:
            return
        device = self.devices.setdefault(path, {})
        device.update(properties)
        rssi = _value(properties, "RSSI")
        if isinstance(rssi, int) and not isinstance(rssi, bool):
            self.strongest[path] = max(rssi, self.strongest.get(path, -1000))

    def signal(self, path: str, member: str, body: tuple) -> None:
        self.signals += 1
        if member == "InterfacesAdded" and len(body) == 2 and isinstance(body[1], dict):
            self._merge(str(body[0]), body[1].get(DEVICE))
        elif member == "PropertiesChanged" and len(body) >= 2 and body[0] == DEVICE:
            self._merge(path, body[1])

    def objects(self, devices: dict[str, dict]) -> None:
        for path, properties in devices.items():
            # What the signals said is newer, so it isn't overwritten.
            known = self.devices.get(path, {})
            self._merge(path, {**properties, **known})

    def answered(self) -> dict[str, dict]:
        """Devices that answered this search: those with a signal strength heard."""
        return {path: d for path, d in self.devices.items() if path in self.strongest}


def _listen(
    bus, heard: Heard, seconds: int, clock: Callable[[], float], cancel: Callable[[], bool]
) -> None:
    end = clock() + seconds
    while (left := end - clock()) > 0 and not cancel() and heard.signals < MAX_SIGNALS:
        for path, member, body in bus.signals(min(0.25, left)):
            heard.signal(path, member, body)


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
    clock: Callable[[], float] | None = None,
    cancel: Callable[[], bool] = lambda: False,
    remember: bool = False,
) -> dict:
    """Search for `seconds`, then stop. Returns counts and each device's kind and signal.

    With `names`, also names and makers. With `remember`, also `sightings`, which hold addresses
    and are only for the owner's memory: the caller takes them out before anything is shown.
    Discovery is stopped in a `finally`, so Ctrl-C (KeyboardInterrupt) or an error still stops
    it, and then goes on up to the caller.
    """
    seconds = max(MIN_SECONDS, min(MAX_SECONDS, int(seconds)))
    result: dict = {"failure": "", "seconds": seconds, "stopped": True, "filtered": False}
    try:
        with (connect or Bus)() as bus:
            before = _objects(bus)
            adapter, properties = _adapter(before)
            if not adapter:
                return {**result, "failure": "no_adapter"}
            if _value(properties, "Powered") is not True:
                return {**result, "failure": "powered_off"}
            known = set(_devices(before, adapter))
            heard = Heard(adapter)
            try:
                bus.watch()
            except BusError:
                pass  # The final object list still works, just with less in it.
            try:
                bus.call(adapter, ADAPTER, "SetDiscoveryFilter", "a{sv}", (FILTER,))
                result["filtered"] = True
            except BusError:
                pass  # An older BlueZ: search without it, and the report says less was heard.
            bus.call(adapter, ADAPTER, "StartDiscovery")
            try:
                _listen(bus, heard, seconds, clock or time.monotonic, cancel)
                heard.objects(_devices(_objects(bus), adapter))
            finally:
                try:
                    bus.call(adapter, ADAPTER, "StopDiscovery")
                except BusError:
                    # It ends anyway when this connection closes, just below.
                    result["stopped"] = False
    except BusError as error:
        return {**result, "failure": _failure(error)}
    return {**result, **_counted(heard, known, names, remember)}


def _companies(device: dict) -> dict[int, bytes]:
    data = _value(device, "ManufacturerData")
    if not isinstance(data, dict):
        return {}
    found = {}
    for cid, item in list(data.items())[:8]:
        payload = item[1] if isinstance(item, tuple) and len(item) == 2 else item
        if isinstance(cid, int) and isinstance(payload, (bytes, bytearray, list)):
            found[cid] = (
                bytes(payload[:64])
                if not isinstance(payload, list)
                else bytes(b for b in payload[:64] if isinstance(b, int) and 0 <= b < 256)
            )
    return found


def _int_or_none(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _counted(heard: Heard, known: set[str], names: bool, remember: bool) -> dict:
    """Counts and per-device facts from what answered. Never an address, outside `sightings`."""
    answered = heard.answered()
    strangers = {path for path, d in answered.items() if _value(d, "Paired") is not True}
    public = set()
    for device in answered.values():
        address = _value(device, "Address")
        if (
            isinstance(address, str)
            and _ADDRESS.fullmatch(address)
            and _value(device, "AddressType") == "public"
        ):
            public.add(address)
    makers = radio.makers(public) if names and public else {}
    listed, sightings = [], []
    for path, device in answered.items():
        uuids = _value(device, "UUIDs")
        uuids = tuple(str(u) for u in uuids[:40]) if isinstance(uuids, list) else ()
        companies = _companies(device)
        icon = _value(device, "Icon")
        found = bluetooth.kind(
            _int_or_none(_value(device, "Class")),
            _int_or_none(_value(device, "Appearance")),
            uuids,
            companies,
            icon if isinstance(icon, str) else "",
        )
        address = _value(device, "Address")
        address = address if isinstance(address, str) and _ADDRESS.fullmatch(address) else ""
        address_type = str(_value(device, "AddressType") or "")
        name = _value(device, "Alias") or _value(device, "Name") or ""
        # BlueZ makes up an alias from the address when a device has no name. That's an
        # address, so it's dropped.
        name = "" if not isinstance(name, str) or _looks_like_address(name) else name
        name = " ".join(sanitize(name).split())[:MAX_NAME]
        rssi = heard.strongest.get(path)
        item = {
            "kind": found.code,
            "maker": found.maker,
            "rssi": rssi,
            "signal": bluetooth.nearness(rssi),
            "address": bluetooth.address_kind(address, address_type),
            "paired": _value(device, "Paired") is True,
            "connected": _value(device, "Connected") is True,
            "new": path not in known,
            "named": bool(name),
        }
        if names:
            item["name"] = name if path in strangers else ""
            if not item["maker"] and address in public:
                item["maker"] = sanitize(radio.maker_of(address, makers))[:60]
        listed.append(item)
        if remember:
            sightings.append(
                {
                    "address": address.upper(),
                    "address_type": address_type,
                    "name": name,
                    "kind": found.code,
                    "maker": found.maker,
                    "rssi": rssi,
                    "pattern": bluetooth.pattern(companies),
                    "index": len(listed) - 1,
                }
            )
    listed_order = sorted(range(len(listed)), key=lambda i: -(listed[i]["rssi"] or -1000))
    order = {old: new for new, old in enumerate(listed_order)}
    for sighting in sightings:
        sighting["index"] = order[sighting["index"]]
    counts = {
        "heard": len(strangers),
        "new": sum(1 for path in strangers if path not in known),
        "paired_nearby": len(answered) - len(strangers),
        "devices": [listed[i] for i in listed_order],
    }
    if remember:
        counts["sightings"] = sightings
    return counts


def _looks_like_address(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}", text.strip()))
