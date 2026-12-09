# Recon R4: radio surroundings

R4 from `docs/recon-plan.md` (section 6) is built: `athena recon radio [--names]`, the Radio card on the Recon page with its names toggle (`n`), and the tests. Everything only listens: NetworkManager's existing list with `--rescan no`, `TYPE,AUTOCONNECT` for saved networks, `/sys/class/net` for your own address, and `rfkill`, `/sys/class/bluetooth` and `systemctl is-active bluetooth` for Bluetooth. BlueZ's cache (`busctl ... GetManagedObjects`) is asked only when the service is already running, since asking a stopped BlueZ over D-Bus could start it, and starting it can switch the radio on. No `bluetoothctl`, no discovery, no rescan. No probe commands were added: everything used was already in `probe.ALLOWED`.

**Branch:** `worktree-agent-a4e6f4c1997ae80dc`, from `recon` at `f1e9bb2`.

## What's built

`packages/recon/src/athena/domains/recon/radio.py`:
- `collect(names=False, sys_root=None, oui_file=None)`. Without `names`, the snapshot holds no SSIDs, no BSSIDs, no Bluetooth names and no addresses at all: each network is kept as `in_use`, `hidden`, `same_name_as_yours`, `security`, `signal`, `channel` and `band`. The twin rule only needs `same_name_as_yours`, which is worked out here before the names are dropped. With `names`, each network also gets its name and a maker (from `/usr/share/hwdata/oui.txt`, only for addresses that aren't random), and unpaired Bluetooth devices their aliases. **Hardware addresses are never kept, even with `--names`.** Your own Wi-Fi address isn't kept either, only whether it's locally administered.
- `judge(data)` is pure. Checks: `recon.radio.wifi`, `.saved`, `.address`, `.bluetooth`, `.bluetooth_nearby`. A missing program is `skipped`, a failed or timed-out one is `failed`, and an empty list says it "doesn't prove nothing is near". A snapshot from before R4 (`{"built": false}`) still says not built.
- Rules, each written as Saw / Means / Do:
  - `recon.wifi.summary`: counts by security and band, hidden count, and that the list "can be minutes old". With names, the list itself.
  - `recon.wifi.yours`: your network's security, signal and channel. Protected Wi-Fi gets `info` and "nothing to worry about here", like the overview. Open, WEP or WPA1-only gets `medium` and points to `athena overview network`. `_exposed` is a copy of the overview's `_wifi_is_exposed`, since domains can't import each other.
  - `recon.wifi.crowded` (`low`, `possible`): other networks on your channel, at 5 or more on 2.4 GHz (within 4 channels, since they overlap) and 3 or more on 5 or 6 GHz (same primary channel). Your own network's other copies aren't counted. It says the width isn't known, so it's a rough guide.
  - `recon.wifi.twin` (`possible`): the same name as yours with different security. `medium` if the copy is exposed and yours isn't, `low` otherwise (a router's guest or WPA3 setting can do this). The detail never includes the name.
  - `recon.wifi.open_nearby` (`info`), `recon.wifi.address_random` (`info` if random, `low` with an `nmcli ... wifi.cloned-mac-address stable` action and undo if not), `recon.wifi.saved_places` (count only, with the commands to list and forget).
  - New prefix `recon.bt.*`: `recon.bt.radio` (off, on, on without its service, or discoverable with the `bluetoothctl discoverable off` command to copy) and `recon.bt.nearby` (counts from the cache, the copy-only `bluetoothctl --timeout 10 scan on`, marked as transmitting, and the tracker note: no tracker detection, use Find My or Android's unknown tracker alerts).
  - `recon.radio.reveals`: section 6.3 said plainly, and the legal line once (UK WTA 2006 s.48, "Athena isn't a lawyer").
- `card()`: three lines, like `12 networks near you. n: names`, `Yours: WPA2, channel 100` (plus `, twin` or `, crowded`), `Bluetooth: on`. The `n` hint lives on the card, so `pane.py`'s status line wasn't touched.

`tools/recon/cli_radio.py`: `--names`. With `--save-snapshot` it's refused (exit 2), so names can never reach a file. The plan's 8.2 allowed names in a snapshot with `--names`; decision 58 ("never kept") is stricter, so I followed that.

`questions.json` (new, in `parts/recon/`): six `says` entries (`radio.nearby`, `.twin`, `.crowded`, `.address`, `.saved`, `.seen`). Other phases: add yours after these. I had to avoid "near me" in the phrasings, since `tests/core/test_ask.py` needs "best pizza near me" to stay unknown.

## Edits outside my files

- **`pane.py`, minimal:** a hidden `n` binding (`action_toggle_names`), a `_names` flag, and `_options()` passed to `report.collect` in `_load` and `_load_one`. A notification says names are shown on the page only and never kept.
- **`tests/recon/test_skeleton.py`:** `test_each_section_says_it_was_not_checked` now has `BUILT = {"radio"}` and skips built sections. R1, R3 and R5: add your section's name to that set, which is a one-line merge.
- **`tests/cli_tree.json`:** regenerated for `--names`.
- **README:** the `radio` bullet only, marked built. The rest of the Recon section still says "Only the skeleton is built so far", and `cli.py`'s epilog still says "Not built yet: every section". Whoever merges the last phase should fix both.

## Found, not fixed: debug-bundle keeps nearby Bluetooth names

The linux part's `athena debug-bundle` saves the overview's raw `busctl ... GetManagedObjects` reply. With the Bluetooth service running, that reply holds every device BlueZ remembers, including nearby strangers' names and hardware addresses. That breaks plan 2.3 rule 2 ("they never reach ... `debug-bundle`"). It's in `packages/linux/.../overview/bundle.py`, so not mine to change. `tests/recon/test_radio.py::test_debug_bundle_holds_no_nearby_bluetooth_names` is `xfail(strict=True)` and proves it, so it'll fail loudly once fixed. The fix is to reduce the `bluetooth` source to counts and the adapter's flags, or drop unpaired devices, before writing. Nearby Wi-Fi names don't reach the bundle, since the overview's Wi-Fi probe reads only `IN-USE,SECURITY` (tested).

## Tests

`tests/recon/test_radio.py`, 38 tests. Probes are faked from the R0 fixtures (`probe.run` patched, and every faked call asserted to be in `probe.ALLOWED`), and sysfs is a small tree in `tmp_path`.
- **Names never kept:** a network name, a Bluetooth name and their addresses are planted. Then `recon radio`, `--json`, `--json --stable`, `recon`, `recon --json`, `--save-snapshot` for both, and `--from-snapshot --names` are run, and their output and every file under the test's XDG folders, `HOME` and `tmp_path` are searched for the bytes. Also: `--names` shows them (so the test can see them), `--names --save-snapshot` is refused and writes nothing, and the page's `n` toggle shows them and then drops them, with no file holding them after.
- Fixtures: 13 networks, 3 hidden, 2 open, yours WPA2 on channel 100, 11 saved (10 autoconnect), address random, Bluetooth on without its service, BlueZ never asked.
- Crowded (by moving "in use" to the 2.4 GHz copy on channel 11: 5 others), twins (weaker is `medium`, WPA3 is `low`, the name isn't in the detail), your own open Wi-Fi, a built-in address, no Wi-Fi card, Wi-Fi off, an empty list, `nmcli` missing, failing and timing out, saved list failing, Bluetooth with its service (counts, names only with `names`), discoverable, BlueZ timing out, Bluetooth off, no radio, nothing readable at all.
- Every finding has Saw / Means / Do lines. A name with `[bold]`, ANSI and a right-to-left override shows as plain text and never reaches an action. The same snapshot gives the same findings. Card lines. Ask matches.

## Real output

`COLUMNS=100 uv run athena recon radio`, on this laptop, with no `--names`, exit 0:

```text
Radio
Bluetooth is on, but its service isn't running
  Saw: 1 Bluetooth radio, not switched off. Service: inactive.
  Means: the radio isn't switched off, but with no service using it, nothing can connect.
  Do: nothing. athena overview bluetooth shows what's paired and connected.
What your radios say about you
  Saw: everything in this section is something any radio near you can hear too.
  Means: nearby network names can say which shops, homes and businesses are near. Your saved 
networks say where you've been. Anyone nearby can see your laptop's Wi-Fi, and its Bluetooth while 
it's on. A random Wi-Fi address helps with the first, but not with a discoverable Bluetooth radio.
  Do: only listen, as Athena does. Hearing network names is how all Wi-Fi works, but capturing what 
other people send is a crime in many countries, such as under section 48 of the UK's Wireless 
Telegraphy Act 2006. Athena isn't a lawyer.
Your Wi-Fi address is random
  Saw: your Wi-Fi card uses a made-up hardware address on the network you're on, not its built-in 
one.
  Means: shops, stations and other networks can't use it to recognise your laptop from place to 
place.
  Do: nothing. It's working.
Your computer remembers 11 Wi-Fi networks
  Saw: 11 saved Wi-Fi networks, 10 of them joined automatically.
  Means: together they say where you've been, like home, work and cafés. Athena only counted them, 
and read no names, but NetworkManager keeps the list.
  Do: forget the ones you won't use again. List them, then delete one by its name.
  nmcli -f NAME,TYPE connection show
  nmcli connection delete NAME
12 Wi-Fi networks near you
  Saw: 12 networks in NetworkManager's list (3 WPA1 WPA2, 7 WPA2, 1 WPA2 WPA3, 1 WPA3; 7 on 2.4 GHz,
5 on 5 GHz; 2 hidden). Athena didn't ask for a new scan, since that transmits, so this list is from 
NetworkManager's last scan and can be minutes old. One router often shows up more than once, once 
per band.
  Means: this is what any Wi-Fi device here can hear. Counts only: names are left out unless you ask
for them, and are never kept.
  Do: to see the names this once, run: athena recon radio --names
  nmcli -f IN-USE,SSID,SECURITY,SIGNAL,CHAN device wifi list --rescan no
Your Wi-Fi: WPA2, channel 100 (5 GHz)
  Saw: the network you're on uses WPA2, with a signal of 61%. No other networks use your channel.
  Means: it's protected with a password, so there's nothing to worry about here.
  Do: nothing.
What I couldn't check
  skipped: Nearby Bluetooth devices weren't read: the Bluetooth service is inactive, and Athena only
asks it when it's already running. This says nothing about what's near you. To check yourself, start
it (systemctl start bluetooth, which may switch the radio on) and run athena recon radio again.

Some of this wasn't checked. See each section's list above.
```

The list had 17 networks an hour earlier and 12 here, which is the "can be minutes old" point in practice. `--names` was also tried here and worked, with makers from `oui.txt`. Its output isn't recorded, since it holds the neighbours' names.

## Not done, and why

- **Order on screen.** `render.py` sorts findings by severity, then rule id, so `recon.bt.radio` comes first and the privacy note sits in the middle. Changing that is `render.py`'s job, and it isn't mine. A per-section order (a `rule order` hook, say) would fix it for every section.
- **`recon.wifi.autoconnect_open`** (plan 6.1, reusing the overview's 4.12 rule): not built. Recon can't import the Linux domain, and the saved-connections probe has no security field. It would need a new probe, `nmcli -t -f TYPE,AUTOCONNECT,802-11-wireless-security.key-mgmt connection show`, which still reads no names, and its own copy of the rule.
- **Saved networks' names with `--names`:** not read. Decision 59 allows it, but it would need a probe with `NAME`, and the count already makes the point. The finding gives the command to list them yourself.
- **Learning links** for the `radio` category: none yet.
- **How old the list is:** `nmcli` doesn't report when it last scanned in these fields, so Athena says "can be minutes old" and doesn't try to measure it.
