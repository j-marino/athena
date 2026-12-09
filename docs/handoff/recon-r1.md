# Recon R1: the USB inventory and the rules for odd devices

R1 from `docs/recon-plan.md` is built: section 3 without the baseline (3.3 is R6). `athena recon usb` lists what's attached, judges it with the rules from 3.2, and reads USBGuard, automount, Thunderbolt and IOMMU state (3.4). The Hardware card on the Recon page shows it, and re-reads every 2 seconds while the page is open.

**Branch:** made from `recon` at `f1e9bb2`. Merge it into `recon`, not `linux-poweruser` or `main`.

## Files

```text
packages/recon/src/athena/domains/recon/
    hardware.py     collect(), judge(), card(), devices() for R2, REFRESH_SECONDS = 2
    usb_sysfs.py    reads devices and interfaces from sysfs: plain file reads, no programs
    usb_rules.py    the device rules, pure: storage_and_keyboard, name_says_drive, adds_network, unknown_ids
    usb_ids.py      the usb.ids reader, cached by path and change time
packages/recon/src/athena/parts/recon/questions.json   two "says" entries, for athena ask
packages/recon/src/athena/tools/recon/cli_usb.py       help text only
tests/recon/test_hardware.py, tests/recon/test_cli_usb.py
tests/recon/fixtures/synthetic/      made-up sysfs trees, and make_trees.py that writes them
```

**Outside my files, kept small:**
- `domains/recon/render.py`: actions are shown with `shlex.join`, not `" ".join`, so a pasted `sh -c 'sudo usbguard generate-policy > rules.conf'` works. One line. Other sections' plain commands look the same as before.
- `tests/recon/test_skeleton.py`: a `BUILT = ("hardware",)` tuple. The "says it wasn't checked" test now skips built sections, and the `usb` case is gone from it. R3 to R5 add their names to `BUILT`.
- README: the `usb` bullet became a paragraph, and "Only the skeleton is built so far" became "The other sections aren't built yet".
- Not changed: `tools/recon/cli.py`'s epilog still says "Not built yet: every section". It's the parent's file, so whoever merges last should fix it.
- No new probe commands. `probe.RECON` already had everything, plus `ip -j route show default` from `ALLOWED`.
- No new CLI options, so `tests/cli_tree.json` is unchanged.

## For R2: `hardware.devices()`

```python
from athena.domains.recon import hardware
hardware.devices(sys_root=hardware.SYS_ROOT, ids_paths=usb_ids.PATHS) -> list[dict]
```

Every attached device, not counting the controllers' root hubs. Each dict has `name` (like `3-4` or `1-4.2`), `parent`, `vendor_id`, `product_id`, `authorized` (True, False, or None if it couldn't be read), `removable` (`fixed` means built in), `hub`, `manufacturer` and `product` (untrusted, already cleaned and cut short), `has_serial` (the serial itself is never kept), `vendor_name`, `product_name` and `ids_known` (from usb.ids, when it was read), `interfaces`, and `interfaces_from`.

Each interface has `name`, `number`, `class`, `subclass`, `protocol` (two lowercase hex digits each), `driver`, `authorized`, and `made`: what the kernel turned it into, like `[{"kind": "disk", "name": "sdb"}]`. `kind` is one of `disk`, `network`, `input`, `bluetooth`, `serial`, `sound`, `camera`. Every `name` in `made` matches `usb_sysfs.KERNEL_NAME`, so `/dev/{name}` can go into a suggested command after `shlex.quote`. HID interfaces also have `hid: {read, keyboard, mouse, fido}`, from their report descriptors.

A blocked device (`authorized` False) has no interfaces in sysfs. Its interfaces then come from its raw `descriptors` file, with `interfaces_from: "descriptors"`, `driver` empty and `authorized` None. `interfaces_from` is empty if neither could be read. `devices()` returns `[]` if sysfs couldn't be listed; `collect()["usb"]["read"]` tells that apart from "nothing attached".

`usb_rules` has the plain-word helpers the guide may want: `is_storage`, `is_keyboard`, `is_fido`, `is_network`, `built_in`, `kind`, `label`, `made_text`, `claims`.

## How it works

**Reading.** `usb_sysfs.read` lists `bus/usb/devices`: `usbN` entries are controllers (`authorized_default`, `interface_authorized_default`), and `N-P[.P]` entries are devices. Each device's interfaces are its `name:C.I` subfolders. "What it turned into" is a walk of each interface's own folder, with links not followed and a cap of 400 folders, looking for `block/`, `net/`, `input/`, `bluetooth/`, `tty/`, `sound/` and `video4linux/` children. HID report descriptors are parsed just enough to find each top-level collection's usage (keyboard `01:06`, mouse `01:02`, FIDO page `f1d0`), capped at 4 KB. So a keyboard that isn't a boot keyboard (`03:00:00`) is still seen as a keyboard.

**Probes.** `systemctl is-active` and `is-enabled usbguard`, `boltctl list`, the journal's USB lines and the default route, plus the three `gsettings` keys only when `XDG_CURRENT_DESKTOP` says GNOME. The page re-reads every 2 s, but sysfs reads are cheap and probes start programs, so probe answers are reused for 10 s (`PROBE_SECONDS`) unless the list of devices or their `authorized` flags changed. Then everything runs again at once. `hardware.forget_cache()` clears it, and the tests do so around each test.

**Automount.** KDE: `kded6rc` or `kded5rc`'s `[Module-device_automounter] autoload`, then `kded_device_automounterrc`'s `[General]` keys. Off is said only if one of them is written as false. On is said only if `autoload`, `AutomountEnabled` and `AutomountOnPlugin` are all written as true. Anything else is `unsupported`, since KDE's defaults differ by version. GNOME: the gsettings keys. Any other desktop: `unsupported`. On this laptop, `autoload=false`, so it's `ran`.

**Thunderbolt and IOMMU.** Controllers are `bus/thunderbolt/devices/domain*`. `recon.hw.iommu_off` needs a controller and an empty `class/iommu`. `boltctl` is only needed if a controller exists. A device's uuid reaches a command only if it's a well-formed uuid; its name is never kept.

## Rules and checks

| Rule | Severity, confidence |
|---|---|
| `recon.usb.attached` | info, certain. The inventory: every device, its parts, drivers and what it made, input devices, and journal plug-ins this boot |
| `recon.usb.storage_and_keyboard` | high, possible. Low if the device is blocked |
| `recon.usb.name_says_drive` | medium, possible. Name says drive, no storage part |
| `recon.usb.adds_network` | high if the default route uses its interface, else medium. Possible. Plugged-in devices only |
| `recon.usb.unknown_ids` | info, certain. Only when usb.ids was read |
| `recon.usb.trust_on_plug` | info, certain |
| `recon.usb.guard_off` | info, certain. The 3.4 steps as copy-only actions, the starter reject rules, the lock-out warning, the undo, and what USBGuard can't do |
| `recon.usb.automount_on`, `recon.usb.autorun_prompt` | low |
| `recon.hw.iommu_off` | medium, likely |
| `recon.hw.thunderbolt_unauthorised` | info, certain |

`recon.usb.new_keyboard` needs the baseline, so it's R6's. The "plugged in while the screen was locked" combined rule isn't built: nothing reads the lock state.

Checks, all `recon.hardware.*`: `usb_devices`, `usb_interfaces`, `usb_names`, `input_devices`, `plug_events`, `trust_at_plug`, `usbguard`, `usbguard_rules` (only when USBGuard is on: root only, so `skipped`), `automount`, `autorun` (GNOME only), `iommu`, `thunderbolt`, and `default_route` (only when a device added a network card). The card says "Nothing odd found" only when `usb_interfaces` ran, so every device's parts were read.

## Fixtures

`tests/recon/fixtures/synthetic/` holds made-up trees, written by `make_trees.py` in the same folder. Each has one controller (`usb1`) and an IOMMU (`dmar0`):

- `badusb`: Kingston ids, `08:06:50` with `usb-storage` and `sdb`, plus `03:01:01` with a keyboard report descriptor and `input20`.
- `security-key`: Yubico ids, a keyboard, a FIDO HID part and a smart card part. No storage, so no rule fires.
- `phone-tethering`: Google ids, RNDIS (`e0:01:03`) with `rndis_host` and `usb0`, `removable=unknown`.
- `hub`: `authorized_default=0`. A hub with a SanDisk stick (`sdc`), a blocked device whose raw descriptors list storage and a keyboard and whose name is "Flash Disk", and a mouse named "USB Flash Drive" with ids not in the list.
- `usb.ids`: a small list in the real format, with a fake vendor line after the class list to prove the reader stops there.

Serials are `SYNTHETIC1` to `SYNTHETIC3`, and a test checks none reaches a snapshot. Still worth recording from real devices (plan 10): a plain stick, a security key, a phone tethering and a hub.

## Real output on this laptop

`COLUMNS=100 uv run athena recon usb`, on 2026-12-09, exit 0. `--json` gives `status: ok` with all ten checks `ran`.

```text
Hardware
1 USB device: 1 built in, 0 plugged in
  Saw: 4 USB controllers and 1 device on them.
    - 3-4, Intel Corp. AX200 Bluetooth (8087:0029), built in: Bluetooth radio, run by btusb. It made
a Bluetooth radio (hci0).
    14 input devices in all, 0 of them keyboards on USB.
    The kernel saw 1 USB device connect this boot.
  Means: Each device says what it is through its parts: a disk, a keyboard, a network card and so
on. Those are claims, and the rules below look for ones that don't fit. "Built in" means wired
inside the computer, like a laptop's Bluetooth.
  Do: Nothing, if you know every device. To see them as a tree yourself:
  lsusb -t
USBGuard isn't on
  Saw: USBGuard isn't installed.
  Means: Nothing decides which USB devices may connect, so every one is allowed. USBGuard lets you
allow the devices you own and block the rest, including a "stick" that also has a keyboard part.
  Do: Only if you want it, use the commands below, in order. Athena never runs them. ...
  (the starter reject rules, the lock-out warning, the undo, and what it can't do)
  sudo dnf install usbguard
  sh -c 'sudo usbguard generate-policy > rules.conf'
  less rules.conf
  sudo grep -E '^(ImplicitPolicyTarget|PresentDevicePolicy)=' /etc/usbguard/usbguard-daemon.conf
  sudo install -m 0600 rules.conf /etc/usbguard/rules.conf
  sudo systemctl enable --now usbguard
New USB devices are trusted the moment they're plugged in
  Saw: Every USB controller here has authorized_default set to 1 (usb1, usb2, usb3, usb4).
  ...
  grep . /sys/bus/usb/devices/usb1/authorized_default /sys/bus/usb/devices/usb2/authorized_default
/sys/bus/usb/devices/usb3/authorized_default /sys/bus/usb/devices/usb4/authorized_default
```

## Not done, and worth knowing

- **Not tested with a real device plugged in.** Every plug-in case is synthetic. The ones most worth checking on real hardware: whether a real stick's `block/sdX` sits where the walk finds it (it should: `host*/target*/*/block/sdX` under the interface), whether a blocked device really keeps a readable `descriptors` file, and that `report_descriptor` is readable as a normal user (the kernel marks it 0444).
- KDE's automounter key names (`AutomountEnabled`, `AutomountOnPlugin`) are from memory of KDE's code, not checked on this machine, which only has `autoload=false`. If they're wrong, the result is `unsupported`, never a wrong "off".
- The page has no `w` live toggle yet; the 2 s refresh is always on while the page is open, as R0's `pane.py` does it.
- Sorting is by severity then rule id, so `recon.usb.attached` (the inventory) comes first among the info findings by its name.
- `athena ask` gets two recon questions, as `says` entries only, since `sections` there means the overview's sections.
