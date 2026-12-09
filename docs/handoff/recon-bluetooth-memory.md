# Recon: a Bluetooth search that hears phones, and an opt-in memory

On top of `recon` at `a327e72`. **Branch:** `worktree-agent-a20529232a270b33d`. Merge it into `recon`.

The owner said: "It didn't find my phone, which has Bluetooth on. I enabled Bluetooth but Athena couldn't see my phone." They also want "Bluetooth devices that have been nearby for more than one scan". It's their home, and they authorized what's needed.

## Why the phone was missed

Tried on the owner's adapter (`hci0`, BlueZ 5.88, service active), counts only:

| Search | Devices that answered |
|---|---|
| 15 s, no discovery filter (what Athena did) | 9 |
| 15 s, `SetDiscoveryFilter {Transport: auto, DuplicateData: true}` | 23 |

1. **No discovery filter: the main cause.** Without one, BlueZ only creates a device for a Low Energy advert that carries a discoverable flag. Phones almost never set it: outside their Bluetooth settings screen they send short adverts with a random private address, changed every 15 minutes or so, usually with no name. With any filter set, BlueZ reports them all.
2. **Results read only at the end.** BlueZ removes a device it hasn't heard for 30 s (`TemporaryTimeout`). Short searches got away with it, but a longer one wouldn't, so the search now listens to `InterfacesAdded` and `PropertiesChanged` while it runs.
3. **Devices with no name were counted but never shown.** Most of them have no name, so a phone was at best one number in a count.
4. **10 s** is about one classic inquiry, which leaves little time for Low Energy. The default is now 20 s, and `--seconds` goes up to 60.
5. **A phone that isn't on its Bluetooth screen can't be recognised by name.** Athena can't fix that, so the output now says it plainly and says what to do.

## What changed

### The search (`tools/recon/bluetooth_scan.py`)

- Before `StartDiscovery`, it calls `SetDiscoveryFilter` with `{"Transport": ("s", "auto"), "DuplicateData": ("b", True)}` (`FILTER`). A BlueZ that refuses it still searches, and the finding says fewer devices were heard (`filtered: false`). The filter belongs to the connection, so it goes when the connection closes.
- `Bus.watch()` adds two match rules: `InterfacesAdded` from `org.bluez`, and `PropertiesChanged` under `/org/bluez`. `Bus.signals(timeout)` returns `(path, member, body)` items.
  - jeepney's local filter compares the sender literally, and signals arrive from BlueZ's unique name (`:1.x`), not from `org.bluez`. So the local filter matches on interface and member only, and the bus has already checked the sender.
- `Heard` merges the signals and the final `GetManagedObjects`, and keeps each device's strongest RSSI. It's capped at 500 devices and 100,000 signals.
- `StopDiscovery` is still called in a `finally`, and the connection still closes. On the real adapter, `Discovering` read `false` afterwards.
- `describe(seconds, page, remember)` replaces `WHAT` and `WHAT_PAGE`. It says what's kept when remembering is on.
- The result has a `devices` list, sorted by signal. Each device has `kind`, `maker`, `rssi`, `signal`, `address` (`public`, `static`, `private` or `unknown`), `paired`, `connected`, `new` and `named`. A device gets `name` only with `--names`. Addresses appear only in `sightings`, and only with `remember=True`. `bluetooth_memory.add_to_result` always pops `sightings`, and `radio._kept_scan` whitelists fields, so even a missed pop can't get an address into a report.

### Kinds and signal (`domains/recon/bluetooth.py`, new and pure)

- Clues are tried strongest first:
  1. Class of Device
  2. Appearance
  3. Apple's Continuity advert types (0x07 AirPods, 0x09 Apple TV, 0x0D/0x0E iPhone hotspot, 0x10/0x0C/0x0F Apple device in use, 0x12 Find My)
  4. Member service UUIDs, like Google's FEF3, FCF1, FE9F, FDF0 and FE2C (Fast Pair), Samsung's FD5A, Tile's FEED, and Apple's FD44 and FCB2
  5. Standard services (HID, heart rate, LE Audio)
  6. Company id
  7. BlueZ's `Icon`
- The company ids, member UUIDs, appearance categories and CoD classes were checked against the SIG's YAML files at `bitbucket.org/bluetooth-SIG/public` (`company_identifiers.yaml`, `member_uuids.yaml`, `appearance_values.yaml`, `class_of_device.yaml`). Apple's types aren't SIG-assigned. They come from public Continuity research, which is why every kind says "probably".
- `PHONE_LIKE` is `phone`, `iphone`, `apple_device`, `android` and `samsung`.
- `nearness(rssi)`: -60 or stronger is `near`, down to -78 is `room` ("in the room"), and weaker is `far` ("farther away"). The text says walls and bodies change it.
- Find My is described as "an AirTag, or an Apple device away from its owner". It's not tracker detection (decision 62): the finding still says Athena can't tell whether something follows you.

### The output (`radio._judge_scan`, through `core/report_view.py` as before)

- Saw: counts, how many look like a phone, and how many sent no name. Then a `- ` line per device, strongest first (40 at most): its kind, its signal word with dBm, your label, its name (only with `--names`), paired or connected, how many searches it was in, and "its address changes".
- A fixed paragraph says why a phone may not show, and to "open Bluetooth settings on the phone and keep it open while Athena searches", hold it near, and try `--seconds 30`. The CLI's "Searching..." line says the same.
- Evidence has `kind_<code>` counts.

### The memory (decision 64, opt-in)

- `athena recon radio remember on|off` is the setting `recon.bluetooth.remember` in `settings.json`. It's off by default. `off` stops adding, and says that what's kept stays until `forget --all`.
- **File:** `~/.local/share/athena/recon/bluetooth.json`.
  - The file is 0600 and its folder 0700. It's written with `O_EXCL` to a temporary file, then renamed. A loose umask is tested.
  - Its shape is `{version, searches: [{number, at, heard}], devices: [...]}`.
  - Each device has `id` (`d1`...), `addresses` (`[{address, type}]`, the last 20), `how` (`public`, `static`, `private`), `name`, `label`, `kind`, `maker`, `first_seen`, `last_seen` (to the minute, UTC), `seen_in` (search numbers), `strongest`, `pattern` and `grouping`.
  - No place, no Wi-Fi names, no network addresses. Caps: 1,000 devices and 200 searches. Anything odd in it is dropped when it's read (`normalised`).
- **Grouping (`bluetooth.record`):**
  1. The same address is the same device.
  2. For a private address, the same name. This is marked `possible`.
  3. The same advert pattern (company id, Apple type or first byte, and length). Only used when exactly one device in this search and one in memory have it, since every iPhone looks alike. This is marked `possible`.
  - Public and static addresses are `certain`, and a name never joins them to another device.
- **The report:** `recon.bt.memory` comes after a search. It says how many devices have been nearby in more than one search and lists them, along with "This time: N new, N seen before, and N seen before but not now". Each line reads like "seen in 3 of the last 5 searches, 7 in all", with the strongest signal, the last time seen, and "possibly the same device each time" where that applies. Names show here without `--names`, because it's the owner's memory.
- **Commands:**
  - `athena recon radio devices [--json]` shows everything.
  - `forget ID|ADDRESS` or `forget --all` (which deletes the file).
  - `name ID|ADDRESS "My phone"`: labels show in later searches as `your "My phone"`.
- **When it records:** the CLI and the page (`b`) both record through `bluetooth_memory.add_to_result`, only when a person runs a search. If the file can't be written, the check `recon.radio.bluetooth_memory` is `failed`.

`radio` is now a Typer group with `invoke_without_command`, so `athena recon radio [--names|--bluetooth-scan ...]` works as before. `tests/cli_tree.json` was regenerated, and only additions were made.

### Graph: `radio.bluetooth_graph(data) -> dict`

`data` is the radio section's snapshot (`report.collect(("radio",), options)["sections"]["radio"]`, or `radio.collect(scan=...)`).

```python
{
    "searched": bool,  # False without a search in data, or if it failed
    "nodes": [
        {"id": "adapter", "type": "adapter", "label": "This computer's Bluetooth"},
        {
            "id": "bt1",
            "type": "device",
            "label": str,  # your label, the device's name only if --names, else the kind
            "kind": str,  # a code from bluetooth.KINDS, like "apple_device", "headphones"
            "kind_text": str,  # "probably an iPhone or other Apple device"
            "maker": str,  # "Apple", or ""
            "signal": "near" | "room" | "far" | "unknown",
            "rssi": int | None,  # strongest dBm heard
            "seen": int | None,  # searches it was in, from the memory. None when remembering is off
            "address": "public" | "static" | "private" | "unknown",
            "new": bool,
        },  # not in BlueZ's cache before this search
        ...,  # devices strongest first, ids bt1, bt2...
    ],
    "edges": [{"source": "adapter", "target": "bt1", "link": "connected" | "paired" | "nearby"}],
}
```

No hardware address is ever in it.

## Docs

- `docs/recon-plan.md`: decision 64 quotes the owner, and the 6.2 bullets were changed.
- README: the Bluetooth search paragraph, "If your phone doesn't show", "Remembering Bluetooth devices, if you turn it on", the "only listens" paragraph, and the Privacy section. The Network bullet used to say "Recon transmits nothing on a radio", which was already wrong after the search was added. It now says it transmits only for a search you asked for.
- CLAUDE.md: one sentence under "Never claim what wasn't checked" names the opt-in exception.
- `recon` epilog: two example lines, and the "never kept" sentence.

## Real search (owner's adapter, service already active, `--seconds 30 --yes`)

These were run with `XDG_CONFIG_HOME` and `XDG_DATA_HOME` in the scratchpad, so the owner's own setting is still off and no real `bluetooth.json` exists in their home. Counts by kind only:

- **Search 1:** 19 answered. android 6, apple_device 4, samsung 4, find_my 2, apple 1, apple_headphones 1, windows 1.
- **Search 2:** 21 answered. android 4, apple_device 4, samsung 4, find_my 4, apple 3, apple_headphones 1, windows 1. The memory then held 24 devices, 16 of them in both searches.

Phone-like devices did appear: devices with Apple (0x004C) and Samsung (0x0075) company ids, and Google service UUIDs (FEF3, FCF1), in both searches. A few were "in the room", and most were "farther away". Nothing was to put back, since Bluetooth was already on. `Discovering` was `false` afterwards. No names were asked for or recorded here.

## Tests

- `tests/recon/test_bluetooth_memory.py` is new, with 44 tests on fake D-Bus only, and no program may start. They cover:
  - the filter being set before `StartDiscovery`, and a refused filter
  - devices only in signals being counted, the strongest RSSI kept, and other adapters' and interfaces' signals ignored
  - nameless devices shown by kind and signal
  - 22 kind cases (company ids, Apple types, UUIDs, CoD, appearance, icon), nearness, address kinds
  - memory off by default, with nothing written and no `sightings` or address in the output
  - remember on and off
  - the file at 0600 in a 0700 folder, with exact keys and the planted Wi-Fi name absent
  - a write failure reported
  - "more than one search", new, and seen before but not now
  - "seen in 1 of the last 5 searches, 3 in all"
  - private addresses grouped by name, and by a unique pattern, as `possible`
  - two look-alikes not grouped, and fixed addresses `certain`
  - an odd file read safely
  - labels, forget one, forget `--all`, `remember off` keeping data
  - the graph's shape, names reaching the graph only with `--names`, and a loose umask
- `tests/recon/test_bluetooth_scan.py`: the fake bus takes signatures and bodies, has a clock and `watch`/`signals`, and expects `SetDiscoveryFilter`. The default is now 20 s and the cap 60.

## Not done

- The Recon page's card and status line don't mention remembering. The finding does. A `devices` view on the page could come later.
- BlueZ's own cache still remembers devices for a while, as it always did. That's BlueZ, not Athena.
- The memory isn't in `debug-bundle`, `--save-snapshot` or the background job, and nothing reads it apart from the commands above.
