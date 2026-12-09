# Recon: Bluetooth kept off, a search on demand, and a real USB stick

Two tasks from the owner, on top of `recon` at `38da6bf`. **Branch:** `worktree-agent-acaf077b4cf105a0c`. Merge it into `recon`.

## 1. Bluetooth for people who keep it off

### Keeping it off for good: `recon.bt.keep_off`

When Bluetooth's service is running or starts at boot, the Radio section adds "To keep Bluetooth off for good", with two copy-only actions and their undo, also written in the text because `render.py` doesn't print `undo`:

- `sudo systemctl disable --now bluetooth.service` (undo `sudo systemctl enable --now bluetooth.service`)
- `rfkill block bluetooth` (undo `rfkill unblock bluetooth`). It's left out if the radio is already blocked.

It says whether the block survives a restart **here**: `radio.block_lasts()` reads `/var/lib/systemd/rfkill` (systemd-rfkill's saved state) and `/proc/cmdline` (`systemd.restore_state=0` turns restoring off). On this laptop the folder exists and the command line doesn't turn it off, so it says the radio stays off after a restart. Unreadable means "couldn't tell", never yes. `/dev/rfkill` has a uaccess ACL for the logged-in user here, so `rfkill` needs no sudo, and the text says "on most desktops".

New probe: `systemctl is-enabled bluetooth`, in `probe.RECON`. It only reads.

### The search: `athena recon radio --bluetooth-scan [--seconds N] [--names] [--yes]`, or `b` on the page

Code: `tools/recon/bluetooth_scan.py` (the search), `cli_radio.py` (the CLI flow), `bluetooth_page.py` (the page), and `radio._judge_scan` (the finding, `recon.bt.scan`, check `recon.radio.bluetooth_scan`).

Flow:
1. Reads the before-state through probes: `systemctl is-active bluetooth` and `rfkill -J`. A missing radio, a hard block or an unreadable rfkill ends it here, before asking.
2. Prints what it does: the search transmits, it needs the service and the radio, counts only, nothing kept, and Athena offers to put things back after. No terminal and no `--yes` means it refuses (exit 2), as the public lookup does.
3. If the service is stopped, it shows `sudo systemctl start bluetooth.service`. If the radio is soft-blocked, it shows `rfkill unblock bluetooth`. The question then becomes "Once you've run those, search for 10 seconds?". With `--yes` and steps needed, it stops there, since there's no one to wait for.
4. It reads the state again. If it still isn't ready, nothing is sent, and it offers to put back anything that did change.
5. It searches over D-Bus, then reads the state again and offers `sudo systemctl stop bluetooth.service` and `rfkill block bluetooth` (as copies) for whatever wasn't on before. Ctrl-C prints "The search was ended", offers the same put-back commands, and exits 130.

**Why Athena only prints `systemctl start`, and never runs it as you with polkit asking:** decision 56 says Athena never runs root itself. A polkit prompt would be root by proxy, and it would come from a tool that says it listens. It's also the kind of password prompt people learn to click through. When a person types the command, they know exactly what they agreed to. Every other change in recon (USBGuard, the found-stick guide) is copy-only too, so this keeps one rule.

**Why jeepney, not `busctl`:** BlueZ ties a discovery to the D-Bus connection that started it, and stops it when that connection closes. Each `busctl call` is its own connection, so `busctl call ... StartDiscovery` would stop the search the moment it returned. `bluetooth_scan.Bus` holds one jeepney connection to the system bus for the whole search: `GetManagedObjects`, `StartDiscovery`, a wait of 3 to 30 s (default 10), `GetManagedObjects`, and `StopDiscovery` in a `finally`. So Ctrl-C or an error still stops it, and a killed Athena can't leave it running either. jeepney was already in the workspace (the screen part), so nothing new is downloaded. `athena-recon` now lists it.

**No processes.** The search starts no programs: its reads go through `safety.probe`, and the commands that change state are only printed. So `tests/test_architecture.py` didn't need to allow processes anywhere. Instead, a new test, `test_only_the_bluetooth_search_may_use_d_bus_in_recon`, allows `jeepney` only in `tools/recon/bluetooth_scan.py`, and checks that file imports no `subprocess` or `socket`. Its docstring gives the reason.

**What's kept (decision 58):** counts by default: unpaired devices that answered (those BlueZ has a signal strength for), how many weren't in its cache before, and paired ones nearby. With `--names`, names and makers too. Makers come from `oui.txt` through `radio.makers()`, and only for public, non-random addresses. A BlueZ alias that is just the address is dropped. Hardware addresses are never shown or kept. `--bluetooth-scan` with `--save-snapshot` or `--from-snapshot` is refused (exit 2). No tracker detection (decision 62): the finding says so.

**Put-back commands are fixed.** The tool passes only keys (`stop_service`, `block_radio`), and `radio.RESTORE` maps them to fixed `Action`s. Unknown keys are dropped.

**The page:** a hidden `b` binding in `pane.py` (two lines plus the action), with the hint on the Radio card (`Bluetooth: on. b: search`). `b` reads the state in a worker. If something needs starting, a notification shows the commands and says "press b again", and the page remembers the before-state in memory (`_bluetooth_before`) until a search has run. Otherwise a `ConfirmDialog` names what it does, and only `y` searches. The page's `n` toggle decides whether names are shown. F5 drops the result.

**Other text changed:** the nearby check's "couldn't check" reason and `recon.bt.nearby`'s action now point to `athena recon radio --bluetooth-scan` instead of `bluetoothctl --timeout 10 scan on`. The action is `user_change`, so it's never `safe_to_run`. The README's "Recon only listens" became "Recon only listens, unless you ask", with a paragraph on keeping Bluetooth off and on the search. `cli.py`'s epilog says the same. The part summary dropped "Only listens."

### The real run, once

Service active (disabled at boot), radio unblocked: `athena recon radio --bluetooth-scan --yes --json`. The result was "Bluetooth search: 3 devices answered", 3 not heard before, 0 paired, check `ran`, and nothing to put back. `Discovering` read `false` afterwards. No names were asked for or recorded.

## 2. The real USB stick (`sda`, port `4-2`)

`athena recon usb` and `usb found`, for real:

- **Found right:** the device `4-2` (`0781:5591`, removable), its one interface `08:06:50` run by `usb-storage`, and the walk to `4-2:1.0/host0/target0:0:0/0:0:0:0/block/sda`. The name "SanDisk Corp. Ultra Flair" comes from `usb.ids`. The stick's own strings are " USB" / " SanDisk 3.2Gen1". No odd-device rule fired: no `storage_and_keyboard`, `name_says_drive`, `adds_network` or `unknown_ids`.
- **Guide with `--device 4-2`:** b says "stop: let in at once, because new devices aren't blocked", which is right, since it was plugged in before step a. c finds only the storage part with a driver, disk `sda`. d gives `sudo blockdev --setro /dev/sda /dev/sda1` and reads both `ro` files as 0. e compares sizes. f says it's still connected.
- **Fixed:** without `--device`, step b said "No new device is waiting yet. Plug the stick in", though a stick was plugged in. It now says the one plugged-in disk device (`4-2`) is already in, was let in at once, to unplug it, do step a and plug it in again, or to follow it with `athena recon usb found --device 4-2`.
- **Mount state (new, `domains/recon/mounts.py`):** reads `/proc/self/mountinfo` (by `major:minor`, from each partition's `dev` in sysfs, and by `/dev/NAME`), or `/proc/mounts` if that can't be read. Only reads files. Mount points are unescaped (`\040`), sanitized and cut short, since a desktop names the folder after the stick's label, and they never go into a command. The inventory line now ends with `sda: nothing on it is mounted.`, or `sda1 is mounted at ...`. There's a new check, `recon.hardware.mounts`, which is `failed` if the mount list couldn't be read, never "not mounted". In the found guide, steps b to e add a note when the stick's partition is mounted: its files are already open, which the steps avoid, so close them and run `udisksctl unmount -b /dev/sda1` (a checked kernel name, quoted).
- **Fixture:** `tests/recon/fixtures/plain-stick/`, recorded with the new `scripts/record_recon_fixtures.py --usb-only --out ...`. The recorder now replaces every device's `serial` with `SERIAL-REDACTED` (controllers' "serials" are PCI addresses and stay), and copies `dev`, `ro`, `size`, `removable` and `partition` for USB disks and partitions. The real serial was grepped for and isn't in any fixture. `tests/recon/test_plain_stick.py` covers the stick, the walk, the name, no false alarm, mount states (including the fallback and an unreadable list), the guide's steps and commands, and the redaction.
- `tests/recon/conftest.py` has an autouse fixture that gives every recon test an empty mount list, so a stick mounted on the real machine can't change a test.

## Tests

`tests/recon/test_bluetooth_scan.py`, 23 tests, with a fake bus answering like jeepney and probes from a dict. Any `subprocess.Popen` fails the test. They cover: the question and "no", no terminal, `--yes` for one run only, the seconds cap, discovery stopping after a search, on Ctrl-C, on an error mid-search, and when `StopDiscovery` fails (the connection still closes), a powered-off or busy radio, no bus, the stopped service shown and never started (no `sudo` or `systemctl start` ever reaches a probe), the before-state offered back (service and rfkill), hard-blocked or missing radios, fixed put-back commands, names only with `--names`, never an address, never in `--json` without it, never saved or in any file, untrusted device names, `athena recon`, `recon radio` and the background job never searching, the keep-off finding and `block_lasts`, and the page (dialog, no, yes, and the stopped-service path remembering the before-state).

Also changed: `test_radio.py` (the card hint, the new scan action), `test_found.py` (`read_state`'s new `proc_root` parameter), and `tests/cli_tree.json` (regenerated for `--bluetooth-scan`, `--seconds` and `--yes`).

## Not done

- `render.py` doesn't print an action's `undo`. The keep-off finding writes it into its text instead. The shared renderer, which another agent is working on, should probably show it.
- If BlueZ comes up with the adapter unpowered (`AutoEnable=false`), the search says so and stops. It doesn't power the adapter, since that's another state change.
- The README's Recon page key list doesn't mention `b`, apart from the new paragraph.
